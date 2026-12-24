// SPDX-License-Identifier: Apache-2.0

//! Who signs a log's checkpoints, and how a reader checks them.
//!
//! A [`Signer`] signs a note's text; a [`Verifier`] holds the public half
//! as signed-note's verifier key, `<name>+<hex ID>+<base64(type || key)>`.
//! atomos signs every note with one signature: RFC 10073's composite,
//! `COMPSIG-MLDSA87-ECDSA-P384-SHA512` (CONTRIBUTING §4), under the
//! namespace of what the note is -- `ledger` for a log's checkpoint,
//! `release-index` and `release-timestamp` for the release index's notes
//! (`atomos-release-index`), each signed and verified under its own, so
//! that one key's signature over one kind of note is none over another --
//! its signature type in the note signed-note's `0xff`
//! followed by the DER of the composite's object identifier
//! ([`signature::OID`]), which no other signature type begins with. A TPM signer
//! (atomos-tpm, roadmap M18.4) is a second [`Signer`], signing with what
//! the TPM offers -- §4's exception for a key inside a TPM -- under a type
//! of its own beside this one. A [`Verifier`] reads the composite's type
//! alone today, and a log opens only under a signer it reads
//! (`Log::open`): M18.4 adds the TPM's type to it.

use atomos_cryptography::{
    base64,
    signature::{self, Namespace, PublicKey, SigningKey},
};
use atomos_secret::Key;

use crate::note;

/// signed-note's signature type for a type it assigns no byte, which a
/// longer identifier follows: here the composite's object identifier.
pub const UNASSIGNED: u8 = 0xff;

/// The composite's public key `public` behind its signature type, as a
/// verifier key carries it and its ID is hashed over.
fn typed(public: &PublicKey) -> Vec<u8> {
    let mut key = vec![UNASSIGNED];
    key.extend_from_slice(&signature::OID);
    key.extend_from_slice(&public.to_bytes());
    key
}

/// What signs a log's checkpoints: a key with a name, its public half
/// known to every reader.
pub trait Signer {
    /// The key's name, as its signature lines carry it.
    fn name(&self) -> &str;

    /// Its signature type followed by its public key, as its verifier key
    /// carries them and its ID is hashed over.
    fn key(&self) -> Vec<u8>;

    /// Its signature over a note's `text`, under the `namespace` of what
    /// the note is. A signer may change with each signature -- a
    /// forward-secure key moves on -- so it is asked mutably.
    ///
    /// # Errors
    ///
    /// [`Refused`], where it cannot sign.
    fn sign(&mut self, namespace: Namespace, text: &[u8]) -> Result<Vec<u8>, Refused>;
}

/// A signer could not sign.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// The composite's software key did not sign: OpenSSL refused.
    #[error("the composite key did not sign the note")]
    Composite(#[source] signature::Unsigned),
    /// A signer whose key lies out of the process -- a TPM's -- could not
    /// reach it.
    #[error("the note's signer could not reach its key")]
    Unreached(#[source] std::io::Error),
}

/// A software key of RFC 10073's composite, made from its seed.
#[derive(Debug)]
pub struct Composite {
    name: String,
    key: SigningKey,
}

impl Composite {
    /// The composite key `seed` makes, named `name`.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where `name` cannot name a key, and [`Error::Seed`]
    /// where the seed makes no key.
    pub fn new(name: &str, seed: &Key) -> Result<Self, Error> {
        if !note::named(name) {
            return Err(Error::Name {
                name: name.to_owned(),
            });
        }
        let key = SigningKey::from_seed(seed).map_err(Error::Seed)?;
        Ok(Self {
            name: name.to_owned(),
            key,
        })
    }
}

impl Signer for Composite {
    fn name(&self) -> &str {
        &self.name
    }

    fn key(&self) -> Vec<u8> {
        typed(&self.key.public())
    }

    fn sign(&mut self, namespace: Namespace, text: &[u8]) -> Result<Vec<u8>, Refused> {
        self.key
            .sign(namespace, text)
            .map(signature::Signature::into_bytes)
            .map_err(Refused::Composite)
    }
}

/// Why a verifier key cannot be had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The name cannot name a key.
    #[error("{name:?} cannot name a key: it is empty or holds a space or a plus")]
    Name {
        /// The name.
        name: String,
    },
    /// The text is not `<name>+<hex ID>+<base64>`.
    #[error("{text:?} is not a verifier key, <name>+<eight hex digits>+<base64>")]
    Form {
        /// The text.
        text: String,
    },
    /// The signature type is not the composite's.
    #[error("the verifier key {name} is of a signature type atomos does not verify")]
    Type {
        /// The key's name.
        name: String,
    },
    /// The public key does not read.
    #[error("the verifier key {name} holds no public key of the composite")]
    Public {
        /// The key's name.
        name: String,
        /// Why it does not read.
        #[source]
        cause: signature::Unreadable,
    },
    /// The ID is not the one the name and the key make.
    #[error(
        "the verifier key {name} names the ID {written:08x}, and its name and key make {made:08x}"
    )]
    Id {
        /// The key's name.
        name: String,
        /// The ID it names.
        written: u32,
        /// The ID its name and key make.
        made: u32,
    },
    /// The seed makes no key.
    #[error("the seed makes no composite key")]
    Seed(#[source] signature::Unmade),
}

/// The note of `text`, signed by `signer` under the `namespace` of what
/// it is: the one way a note of atomos is signed, a log's checkpoint and
/// the release index's notes alike.
///
/// # Errors
///
/// [`Refused`], where the signer does not sign.
pub fn signed(
    text: String,
    namespace: Namespace,
    signer: &mut impl Signer,
) -> Result<String, Refused> {
    let signature = signer.sign(namespace, text.as_bytes())?;
    Ok(note::Note {
        text,
        signatures: vec![note::Signature {
            name: signer.name().to_owned(),
            id: note::id(signer.name(), &signer.key()),
            signature,
        }],
    }
    .write())
}

/// Why a note is not one its reader trusts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Distrusted {
    /// A trusted key's signature does not verify.
    #[error("the signature of {name} over the note does not verify")]
    Forged {
        /// The key's name.
        name: String,
    },
    /// No trusted key signed it.
    #[error("no key the reader trusts signed the note")]
    Untrusted,
}

/// Whether `note`, signed under `namespace`, is one a reader trusting the
/// keys `trusted` takes, as signed-note says: a signature by a key of
/// `trusted` -- known by its name and ID together -- must verify, a
/// signature by any other is passed over, and one at least must be by a
/// trusted key. The one way a note of atomos is trusted.
///
/// # Errors
///
/// [`Distrusted::Forged`] where a trusted key's signature does not verify,
/// and [`Distrusted::Untrusted`] where none is by a trusted key.
pub fn trusted(
    note: &note::Note,
    namespace: Namespace,
    trusted: &[Verifier],
) -> Result<(), Distrusted> {
    let mut verified = false;
    for line in &note.signatures {
        let Some(key) = trusted
            .iter()
            .find(|key| key.name() == line.name && key.id() == line.id)
        else {
            continue;
        };
        if !key.verify(namespace, note.text.as_bytes(), &line.signature) {
            return Err(Distrusted::Forged {
                name: line.name.clone(),
            });
        }
        verified = true;
    }
    if verified {
        Ok(())
    } else {
        Err(Distrusted::Untrusted)
    }
}

/// A key a reader checks signatures by.
#[derive(Debug, Clone)]
pub struct Verifier {
    name: String,
    id: u32,
    key: PublicKey,
}

impl Verifier {
    /// The verifier of what `signer` signs.
    ///
    /// # Errors
    ///
    /// As [`read`] refuses the key the signer hands.
    pub fn of(signer: &impl Signer) -> Result<Self, Error> {
        made(signer.name(), &signer.key(), None)
    }

    /// The key's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The key's ID.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The verifier key, as signed-note writes it.
    #[must_use]
    pub fn write(&self) -> String {
        let key = typed(&self.key);
        format!("{}+{:08x}+{}", self.name, self.id, base64::encode(&key))
    }

    /// Whether `signature` is this key's over `text`, made under
    /// `namespace`.
    #[must_use]
    pub fn verify(&self, namespace: Namespace, text: &[u8], signature: &[u8]) -> bool {
        self.key.verify(namespace, text, signature)
    }
}

/// The verifier key `text`, as signed-note writes it.
///
/// # Errors
///
/// [`Error::Form`] where it is not `<name>+<hex ID>+<base64>`,
/// [`Error::Name`] where the name names no key, [`Error::Type`] where the
/// type is not the composite's, [`Error::Public`] where the key does not
/// read, and [`Error::Id`] where the ID is not the one the name and key
/// make.
pub fn read(text: &str) -> Result<Verifier, Error> {
    let form = || Error::Form {
        text: text.to_owned(),
    };
    let mut parts = text.splitn(3, '+');
    let (Some(name), Some(id), Some(key)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(form());
    };
    let canonical_id = id.len() == 8
        && id
            .bytes()
            .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit));
    let id = canonical_id
        .then(|| u32::from_str_radix(id, 16).ok())
        .flatten()
        .ok_or_else(form)?;
    let key = base64::decode(key)
        .ok()
        .filter(|bytes| base64::encode(bytes) == key)
        .ok_or_else(form)?;
    made(name, &key, Some(id))
}

/// The verifier of `name` and `key` -- type and public key -- held to the
/// ID `written`, where one is written.
fn made(name: &str, key: &[u8], written: Option<u32>) -> Result<Verifier, Error> {
    if !note::named(name) {
        return Err(Error::Name {
            name: name.to_owned(),
        });
    }
    let public = key
        .strip_prefix(&[UNASSIGNED])
        .and_then(|rest| rest.strip_prefix(&signature::OID[..]))
        .ok_or_else(|| Error::Type {
            name: name.to_owned(),
        })?;
    let public = PublicKey::from_bytes(public).map_err(|cause| Error::Public {
        name: name.to_owned(),
        cause,
    })?;
    let made = note::id(name, key);
    match written {
        Some(written) if written != made => Err(Error::Id {
            name: name.to_owned(),
            written,
            made,
        }),
        _ => Ok(Verifier {
            name: name.to_owned(),
            id: made,
            key: public,
        }),
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::base64;
    use atomos_cryptography::signature::Namespace;
    use atomos_secret::Key;

    use super::{Composite, Error, Signer, Verifier, read};
    use crate::note;

    /// The composite's type in a note: 0xff and the DER of
    /// 1.3.6.1.5.5.7.6.49.
    const TYPE: [u8; 11] = [
        0xff, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31,
    ];

    fn signer(name: &str, seed: u8) -> Composite {
        Composite::new(name, &Key::new(Box::new([seed; 32]))).expect("a key")
    }

    #[test]
    fn a_verifier_key_is_written_and_read_back_and_checks_its_signer_s_signatures() {
        let mut signer = signer("example.com/log", 1);
        let verifier = Verifier::of(&signer).expect("a verifier");
        assert_eq!(verifier.name(), "example.com/log");
        assert_eq!(verifier.id(), note::id("example.com/log", &signer.key()));
        let written = verifier.write();
        assert!(written.starts_with(&format!("example.com/log+{:08x}+/w", verifier.id())));
        let read_back = read(&written).expect("a verifier key");
        assert_eq!(read_back.write(), written);
        let signature = signer.sign(Namespace::Ledger, b"text\n").expect("signed");
        assert!(read_back.verify(Namespace::Ledger, b"text\n", &signature));
        assert!(!read_back.verify(Namespace::Ledger, b"other\n", &signature));
        // Under another namespace the same text's signature is none.
        assert!(!read_back.verify(Namespace::ReleaseIndex, b"text\n", &signature));
        // Its type: 0xff and the composite's object identifier, as DER.
        assert_eq!(&signer.key()[..TYPE.len()], &TYPE);
        assert_eq!(signer.key().len(), TYPE.len() + 2689);
    }

    #[test]
    fn a_verifier_key_of_another_form_type_name_or_id_is_refused() {
        let verifier = Verifier::of(&signer("example.com/log", 1)).expect("a verifier");
        let written = verifier.write();
        // The base64 may hold a plus itself: the key is what follows the
        // second.
        let parts: Vec<&str> = written.splitn(3, '+').collect();
        let name_and_id = format!("{}+{}", parts[0], parts[1]);
        let key = base64::decode(parts[2]).expect("base64");
        for text in [
            "example.com/log".to_owned(),
            "example.com/log+00000000".to_owned(),
            written.replacen('+', "+0", 1),
            written.to_uppercase(),
            format!("{name_and_id}+{}x", base64::encode(&key)),
            format!("{name_and_id}+{}", &base64::encode(&key)[1..]),
        ] {
            assert!(
                matches!(read(&text), Err(Error::Form { .. } | Error::Id { .. })),
                "{text}"
            );
        }
        let id = format!("{:08x}", verifier.id());
        assert!(matches!(
            read(&written.replacen(&id, "00000000", 1)),
            Err(Error::Id { written: 0, .. })
        ));
        let mut ed25519 = vec![0x01];
        ed25519.extend_from_slice(&[0; 32]);
        let refused = read(&format!(
            "a+{:08x}+{}",
            note::id("a", &ed25519),
            base64::encode(&ed25519)
        ))
        .expect_err("another type");
        assert!(matches!(refused, Error::Type { .. }));
        assert!(refused.to_string().contains("does not verify"));
        let mut short = TYPE.to_vec();
        short.extend_from_slice(&[4; 100]);
        let refused = read(&format!(
            "a+{:08x}+{}",
            note::id("a", &short),
            base64::encode(&short)
        ))
        .expect_err("no key");
        assert!(matches!(refused, Error::Public { .. }));
        assert!(matches!(
            read(&format!("a b+{id}+{}", base64::encode(&key))),
            Err(Error::Name { .. })
        ));
    }

    #[test]
    fn a_signer_is_named_as_a_key_may_be_and_its_seed_is_not_shown() {
        assert!(matches!(
            Composite::new("a+b", &Key::new(Box::new([1; 32]))),
            Err(Error::Name { name }) if name == "a+b"
        ));
        assert_eq!(
            format!("{:?}", signer("example.com/log", 9)),
            "Composite { name: \"example.com/log\", key: SigningKey(withheld) }"
        );
    }
}
