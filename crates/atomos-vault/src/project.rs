// SPDX-License-Identifier: Apache-2.0

//! The project's vault, encrypted per administrator (decision 0057, Q-350,
//! Q-393): every secret of the project, opened by any administrator's own
//! key, with no passphrase shared among them.
//!
//! The entries are sealed with the vault's key as a machine's vault seals
//! them (AES-256-GCM-SIV, each bound to its name), and the file is sealed
//! whole with it (decision 0019). What is new is how the key is kept: not
//! under a passphrase but once for each administrator, encrypted to their
//! public key ([`crate::administrator`], decision 0060). The file is
//! committed in the project's repository, and nothing else keeps it.
//!
//! ```text
//! atomos project vault
//! recipient SHA256:08lq… <share> <key>   <- the key, for each administrator
//! pppoe-isp\t3sT…                         <- an entry: name, tab, sealed value
//! wlan-office\t9kd…\tgenerated            <- one atomos made, said so
//! compartment machines/gw01 Zp2…         <- a compartment, its body sealed
//! sealed 8kQw…                            <- every line above, sealed
//! ```
//!
//! The private keys the project keeps are in its compartments
//! ([`crate::compartment`], Q-489): each machine's own. Nothing else keeps
//! them.
//!
//! An administrator added is one line more, and nothing else changes. An
//! administrator removed takes the key with them: the vault is sealed again
//! under a new one, for those who stay -- and what the one who left could
//! read before is what [`Vault::rekeyed`]'s caller lists for rotation.
//!
//! The vault also keeps an [`Anchor`], sealed with its key on a line of its
//! own after the recipients (`anchor <sealed>`): the founder, the owners --
//! the administrators admitted to `full` -- every other administrator
//! admitted with what they were appointed to, and the recovery key with its
//! generation, as the project's file said when a holder of the key last
//! wrote the vault. The
//! project's file is anyone's who commits; the anchor is only a key holder's,
//! so that a list or a recovery block put back or written by hand differs
//! from it.

use std::collections::BTreeMap;

use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::{random, seal};
use atomos_secret::SecretBox;

use crate::administrator::recipient::{self, KEY, Stanza};
use crate::administrator::{PrivateKey, PublicKey};
use crate::compartment::{Body, BodyName, Compartment};
use crate::format::{self, Error};

/// The first line of a project's vault.
pub const MAGIC: &str = "atomos project vault";

/// What a recipient's line starts with.
const RECIPIENT: &str = "recipient ";

/// What the anchor's line starts with.
const ANCHOR: &str = "anchor ";

/// What a compartment's line starts with.
const COMPARTMENT: &str = "compartment ";

/// What the anchor is sealed bound to: no entry's name, which has no space.
const ANCHORED: &[u8] = b"atomos project vault anchor";

/// Who the project's administrators are, as the vault keeps it: the
/// founder's key, every owner's, every other admitted administrator's with
/// what they were appointed to, and the recovery key with its generation --
/// how many times it was replaced -- each by fingerprint. What the project's
/// file says of them is held to it wherever the vault is opened.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Anchor {
    /// The fingerprint of the first administrator's key, who admitted
    /// themselves.
    pub founder: Option<String>,
    /// The fingerprints of every owner's key: the administrators admitted to
    /// `full`, to whom the vault is encrypted.
    pub administrators: std::collections::BTreeSet<String>,
    /// Every other administrator admitted, by the fingerprint of the key
    /// their admission is over -- which their own renewals leave as it is --
    /// with their appointment's [`line`]: an admission removed or narrowed
    /// and put back again differs from it (decision 0096).
    ///
    /// [`line`]: crate::administrator::Appointment::line
    pub appointed: BTreeMap<String, String>,
    /// The recovery key's fingerprint, and its generation.
    pub recovery: Option<(String, usize)>,
}

impl Anchor {
    /// Its lines: `founder`, each `administrator`, each `appointed` with its
    /// appointment, and `recovery` with its generation, a fingerprint a
    /// line.
    fn lines(&self) -> String {
        let founder = self.founder.iter().map(|key| format!("founder {key}\n"));
        let administrators = self
            .administrators
            .iter()
            .map(|key| format!("administrator {key}\n"));
        let appointed = self
            .appointed
            .iter()
            .map(|(key, appointment)| format!("appointed {key} {appointment}\n"));
        let recovery = self
            .recovery
            .iter()
            .map(|(key, generation)| format!("recovery {key} {generation}\n"));
        founder
            .chain(administrators)
            .chain(appointed)
            .chain(recovery)
            .collect()
    }

    /// The anchor `lines` say.
    fn read(lines: &str) -> Result<Self, Error> {
        let damaged = |what: &str| Error::Damaged {
            what: format!("the anchor's line {what:?} is none it writes"),
        };
        let mut anchor = Self::default();
        for line in lines.lines() {
            if let Some(appointed) = line.strip_prefix("appointed ") {
                let (key, appointment) = appointed
                    .split_once(' ')
                    .filter(|(key, appointment)| {
                        !key.is_empty()
                            && !appointment.is_empty()
                            && !anchor.appointed.contains_key(*key)
                    })
                    .ok_or_else(|| damaged(line))?;
                anchor
                    .appointed
                    .insert(key.to_owned(), appointment.to_owned());
                continue;
            }
            let words: Vec<&str> = line.split(' ').collect();
            match words.as_slice() {
                ["founder", key] if anchor.founder.is_none() => {
                    anchor.founder = Some((*key).to_owned());
                }
                ["administrator", key] if anchor.administrators.insert((*key).to_owned()) => {}
                ["recovery", key, generation] if anchor.recovery.is_none() => {
                    let generation = generation.parse().map_err(|_| damaged(line))?;
                    anchor.recovery = Some(((*key).to_owned(), generation));
                }
                _ => return Err(damaged(line)),
            }
        }
        Ok(anchor)
    }

    /// Where `said`, what the project's file says, differs from this, what
    /// the vault keeps: each difference, said. None where they agree -- and
    /// where the file only lacks an administrator without `full` whom this
    /// keeps: one who removed themselves, which needs no holder of the
    /// vault's key (decision 0096), and which grants nobody anything.
    #[must_use]
    pub fn differences(&self, said: &Self) -> Vec<String> {
        let mut out = Vec::new();
        if self.founder != said.founder {
            out.push(format!(
                "the first administrator: the vault keeps {}, the project's file says {}",
                self.founder.as_deref().unwrap_or("none"),
                said.founder.as_deref().unwrap_or("none")
            ));
        }
        for key in said.administrators.difference(&self.administrators) {
            out.push(format!(
                "{key}, whom the project's file admits and the vault does not"
            ));
        }
        for key in self.administrators.difference(&said.administrators) {
            out.push(format!(
                "{key}, whom the vault admits and the project's file does not"
            ));
        }
        for (key, appointment) in &said.appointed {
            match self.appointed.get(key) {
                Some(kept) if kept == appointment => {}
                Some(kept) => out.push(format!(
                    "{key}: the vault keeps them appointed as {kept:?}, the project's file \
                     says {appointment:?}"
                )),
                None => out.push(format!(
                    "{key}, appointed as {appointment:?} by the project's file and by the vault \
                     not at all"
                )),
            }
        }
        if self.recovery != said.recovery {
            let told = |recovery: &Option<(String, usize)>| {
                recovery.as_ref().map_or_else(
                    || "none".to_owned(),
                    |(key, generation)| format!("{key}, replaced {generation} time(s)"),
                )
            };
            out.push(format!(
                "the recovery key: the vault keeps {}, the project's file says {}",
                told(&self.recovery),
                told(&said.recovery)
            ));
        }
        out
    }
}

/// What an entry atomos made says after its value.
const GENERATED: &str = "generated";

/// One entry, sealed: its value, and whether atomos made it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    /// The value, sealed with the vault's key and bound to its name.
    sealed: Vec<u8>,
    /// Whether atomos made the value rather than a person: what can be made
    /// again by itself when it has to change.
    generated: bool,
}

/// A project's vault as it was read, before anything is opened: who it is
/// encrypted to, and the names of its entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The key, for each administrator by the fingerprint of their key.
    recipients: BTreeMap<String, Stanza>,
    /// The anchor, sealed, where it has one.
    anchor: Option<Vec<u8>>,
    /// The entries, by name.
    entries: BTreeMap<String, Entry>,
    /// The compartments, each its body sealed.
    compartments: BTreeMap<Compartment, Vec<u8>>,
    /// The seal over the whole file, and what it was made over.
    seal: (Vec<u8>, Vec<u8>),
}

impl Sealed {
    /// The fingerprints of the keys it is encrypted to, in order.
    pub fn recipients(&self) -> impl Iterator<Item = &str> {
        self.recipients.keys().map(String::as_str)
    }

    /// The names of its entries, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// Whether atomos made the entry `name`.
    #[must_use]
    pub fn is_generated(&self, name: &str) -> bool {
        self.entries.get(name).is_some_and(|entry| entry.generated)
    }

    /// The compartments it holds, in order.
    pub fn compartments(&self) -> impl Iterator<Item = &Compartment> {
        self.compartments.keys()
    }
}

/// Read a project's vault, opening nothing: what `atomos validate` resolves
/// a reference against, and how a file is told to be one.
///
/// # Errors
///
/// [`Error::PassphraseForm`] for a vault sealed under a passphrase, as a
/// project's was before decision 0057; [`Error::Damaged`], saying what about
/// the file is not a project's vault, for anything else.
pub fn read(written: &str) -> Result<Sealed, Error> {
    let damaged = |what: String| Error::Damaged { what };
    let mut start = 0;
    let mut first = true;
    let mut recipients = BTreeMap::new();
    let mut anchor = None;
    let mut entries = BTreeMap::new();
    let mut compartments = BTreeMap::new();
    let mut seal = None;
    for raw in written.split_inclusive('\n') {
        let at = start;
        start += raw.len();
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        if first {
            if line == format::MAGIC {
                return Err(Error::PassphraseForm);
            }
            if line != MAGIC {
                return Err(damaged(format!("the first line is not {MAGIC:?}")));
            }
            first = false;
            continue;
        }
        if seal.is_some() {
            return Err(damaged(
                "there is something after the seal, which is the last line".to_owned(),
            ));
        }
        if let Some(sealed) = line.strip_prefix(format::SEAL) {
            let sealed = atomos_cryptography::base64::decode_unpadded(sealed)
                .map_err(|_| damaged("the seal is not base64".to_owned()))?;
            seal = Some((sealed, format::covered(&written[..at])));
            continue;
        }
        if compartment_read(line, &mut compartments)? {
            continue;
        }
        if let Some(sealed) = line.strip_prefix(ANCHOR) {
            if !entries.is_empty() || anchor.is_some() {
                return Err(damaged(
                    "the anchor is not once, between the recipients and the entries".to_owned(),
                ));
            }
            anchor = Some(
                atomos_cryptography::base64::decode_unpadded(sealed)
                    .map_err(|_| damaged("the anchor is not base64".to_owned()))?,
            );
            continue;
        }
        if let Some(recipient) = line.strip_prefix(RECIPIENT) {
            if !entries.is_empty() || anchor.is_some() {
                return Err(damaged(
                    "a recipient comes after an entry or the anchor, and every recipient comes \
                     first"
                        .to_owned(),
                ));
            }
            let (fingerprint, stanza) = recipient_line(recipient)?;
            if recipients.insert(fingerprint.clone(), stanza).is_some() {
                return Err(damaged(format!(
                    "the recipient {fingerprint} is in it twice"
                )));
            }
            continue;
        }
        let (name, entry) = entry_line(
            line,
            recipients.len() + entries.len() + usize::from(anchor.is_some()) + 2,
        )?;
        if entries.insert(name.clone(), entry).is_some() {
            return Err(damaged(format!("the entry {name:?} is in it twice")));
        }
    }
    if first {
        return Err(damaged(format!("the first line is not {MAGIC:?}")));
    }
    let seal = seal.ok_or_else(|| {
        damaged(
            "a vault ends with its seal, and this one does not: it was cut short, or the seal \
             was taken away"
                .to_owned(),
        )
    })?;
    if recipients.is_empty() {
        return Err(damaged(
            "it is encrypted to nobody, and a vault nobody can open is none".to_owned(),
        ));
    }
    Ok(Sealed {
        recipients,
        anchor,
        entries,
        compartments,
        seal,
    })
}

/// Whether `line` is a compartment's, read into `compartments` where it is.
/// Any other line after a compartment's is refused: the compartments come
/// last, before the seal.
fn compartment_read(
    line: &str,
    compartments: &mut BTreeMap<Compartment, Vec<u8>>,
) -> Result<bool, Error> {
    let damaged = |what: String| Error::Damaged { what };
    if let Some(compartment) = line.strip_prefix(COMPARTMENT) {
        let (name, sealed) = compartment_line(compartment)?;
        if compartments.insert(name.clone(), sealed).is_some() {
            return Err(damaged(format!("the compartment {name} is in it twice")));
        }
        return Ok(true);
    }
    if !compartments.is_empty() {
        return Err(damaged(
            "a line comes after a compartment, and the compartments come last, before the seal"
                .to_owned(),
        ));
    }
    Ok(false)
}

/// A compartment's line, after `compartment `: its compartment and its body,
/// sealed.
fn compartment_line(line: &str) -> Result<(Compartment, Vec<u8>), Error> {
    let damaged = |what: String| Error::Damaged { what };
    let (name, sealed) = line.split_once(' ').ok_or_else(|| {
        damaged(format!(
            "the compartment line {line:?} is not a name and a sealed body"
        ))
    })?;
    let compartment = Compartment::named(name)?;
    let sealed = atomos_cryptography::base64::decode_unpadded(sealed).map_err(|_| {
        damaged(format!(
            "the compartment {compartment}'s body is not base64"
        ))
    })?;
    Ok((compartment, sealed))
}

/// A recipient's line, after `recipient `: its fingerprint and its stanza.
fn recipient_line(recipient: &str) -> Result<(String, Stanza), Error> {
    let damaged = |what: String| Error::Damaged { what };
    let mut words = recipient.split(' ');
    let (Some(fingerprint), Some(share), Some(body), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(damaged(
            "a recipient's line is not its fingerprint, the share and the key".to_owned(),
        ));
    };
    if !fingerprint.starts_with("SHA256:") {
        return Err(damaged(format!(
            "{fingerprint:?} is not a key's fingerprint, `SHA256:…`"
        )));
    }
    let (Some(share), Some(body)) = (
        atomos_cryptography::base64::decode_unpadded(share).ok(),
        atomos_cryptography::base64::decode_unpadded(body).ok(),
    ) else {
        return Err(damaged(format!(
            "the recipient {fingerprint}'s line is not base64"
        )));
    };
    Ok((fingerprint.to_owned(), Stanza { share, body }))
}

/// An entry's line, the `number`th of the file: its name and its entry.
fn entry_line(line: &str, number: usize) -> Result<(String, Entry), Error> {
    let damaged = |what: String| Error::Damaged { what };
    let mut parts = line.split(format::SEPARATOR);
    let (Some(name), Some(sealed), marked, None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(damaged(format!(
            "line {number} is neither a recipient nor an entry"
        )));
    };
    crate::usable_name(name)?;
    let generated = match marked {
        None => false,
        Some(GENERATED) => true,
        Some(_) => {
            return Err(damaged(format!(
                "the entry {name:?} says something after its value other than {GENERATED:?}"
            )));
        }
    };
    let sealed = atomos_cryptography::base64::decode_unpadded(sealed)
        .map_err(|_| damaged(format!("the entry {name:?} is not base64")))?;
    Ok((name.to_owned(), Entry { sealed, generated }))
}

/// A project's vault, open.
pub struct Vault {
    /// The key its entries and its seal are made with.
    key: SecretBox<[u8; KEY]>,
    /// The key, for each administrator.
    recipients: BTreeMap<String, Stanza>,
    /// The anchor, sealed, where it has one.
    anchor: Option<Vec<u8>>,
    /// The entries, sealed.
    entries: BTreeMap<String, Entry>,
    /// The compartments, each its body sealed.
    compartments: BTreeMap<Compartment, Vec<u8>>,
}

impl std::fmt::Debug for Vault {
    /// Without the key, and without the ciphertexts.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Vault")
            .field("recipients", &self.recipients.keys().collect::<Vec<_>>())
            .field("entries", &self.entries.len())
            .field(
                "compartments",
                &self.compartments.keys().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// A new vault, empty, encrypted to `administrators`.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for no administrator -- a vault nobody can open --
    /// or a machine that cannot produce randomness.
    pub fn create(administrators: &[PublicKey]) -> Result<Self, Error> {
        let mut vault = Self {
            key: new_key()?,
            recipients: BTreeMap::new(),
            anchor: None,
            entries: BTreeMap::new(),
            compartments: BTreeMap::new(),
        };
        vault.encrypted_to(administrators)?;
        Ok(vault)
    }

    /// Open a vault with an administrator's key -- only if every line is the
    /// one its seal was made over.
    ///
    /// # Errors
    ///
    /// [`Error::Recipient`] where it is not encrypted to `key`;
    /// [`Error::Damaged`] where the line that is does not open, or the file
    /// is no vault; [`Error::Unsealed`] where a line was changed.
    pub fn open(written: &str, key: &PrivateKey) -> Result<Self, Error> {
        let file = read(written)?;
        let fingerprint = key.public().map_err(|error| said(&error))?.fingerprint();
        let stanza = file
            .recipients
            .get(&fingerprint)
            .ok_or_else(|| Error::Recipient {
                fingerprint: fingerprint.clone(),
            })?;
        let opened = recipient::unwrap(key, stanza).ok_or_else(|| Error::Damaged {
            what: format!("the line for {fingerprint} does not open with that key"),
        })?;
        let (sealed, over) = &file.seal;
        seal::unseal(&opened, sealed, over).map_err(|seal::Shut| Error::Unsealed)?;
        Ok(Self {
            key: opened,
            recipients: file.recipients,
            anchor: file.anchor,
            entries: file.entries,
            compartments: file.compartments,
        })
    }

    /// The [`Anchor`] it keeps; none for one made and not anchored yet.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] where it does not open with the vault's key, or
    /// says what no anchor says.
    pub fn anchor(&self) -> Result<Option<Anchor>, Error> {
        let Some(sealed) = &self.anchor else {
            return Ok(None);
        };
        let lines =
            seal::unseal(&self.key, sealed, ANCHORED).map_err(|seal::Shut| Error::Damaged {
                what: "the anchor does not open with this vault's key".to_owned(),
            })?;
        let lines =
            String::from_utf8(lines.expose_secret().clone()).map_err(|_| Error::Damaged {
                what: "the anchor is not text".to_owned(),
            })?;
        Anchor::read(&lines).map(Some)
    }

    /// Keep `anchor` in place of the one it kept.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce a nonce.
    pub fn anchored(&mut self, anchor: &Anchor) -> Result<(), Error> {
        self.anchor = Some(seal::seal(&self.key, anchor.lines().as_bytes(), ANCHORED)?);
        Ok(())
    }

    /// The fingerprints of the keys it is encrypted to, in order.
    pub fn recipients(&self) -> impl Iterator<Item = &str> {
        self.recipients.keys().map(String::as_str)
    }

    /// The names of its entries, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// Whether it holds an entry by that name.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// Whether atomos made the entry `name`.
    #[must_use]
    pub fn is_generated(&self, name: &str) -> bool {
        self.entries.get(name).is_some_and(|entry| entry.generated)
    }

    /// Put a secret a person gave in, or replace the one that is there.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name a vault cannot hold, [`Error::Unusable`] if
    /// the machine cannot produce a nonce.
    pub fn put(&mut self, name: &str, secret: &SecretBox<Vec<u8>>) -> Result<(), Error> {
        self.kept(name, secret, false)
    }

    /// Put a secret atomos made in: what it can make again by itself when it
    /// has to change -- after an administrator left, above all.
    ///
    /// # Errors
    ///
    /// As [`Self::put`].
    pub fn put_generated(&mut self, name: &str, secret: &SecretBox<Vec<u8>>) -> Result<(), Error> {
        self.kept(name, secret, true)
    }

    fn kept(
        &mut self,
        name: &str,
        secret: &SecretBox<Vec<u8>>,
        generated: bool,
    ) -> Result<(), Error> {
        crate::usable_name(name)?;
        let sealed = seal::seal(&self.key, secret.expose_secret(), name.as_bytes())?;
        self.entries
            .insert(name.to_owned(), Entry { sealed, generated });
        Ok(())
    }

    /// One secret, by name.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when there is no such entry, [`Error::Damaged`]
    /// when it does not open.
    pub fn get(&self, name: &str) -> Result<SecretBox<Vec<u8>>, Error> {
        let entry = self.entries.get(name).ok_or_else(|| Error::Missing {
            name: name.to_owned(),
        })?;
        seal::unseal(&self.key, &entry.sealed, name.as_bytes()).map_err(|seal::Shut| {
            Error::Damaged {
                what: format!("the entry {name:?} does not open with this vault's key"),
            }
        })
    }

    /// Take an entry out. Answers whether there was one.
    pub fn remove(&mut self, name: &str) -> bool {
        self.entries.remove(name).is_some()
    }

    /// The compartments it holds, in order.
    pub fn compartments(&self) -> impl Iterator<Item = &Compartment> {
        self.compartments.keys()
    }

    /// The body of `compartment`, open: empty where the vault holds none.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] where it does not open with the vault's key -- it
    /// was sealed for another compartment, or another vault -- or opens to
    /// bytes no body is.
    pub fn compartment(&self, compartment: &Compartment) -> Result<Body, Error> {
        let Some(sealed) = self.compartments.get(compartment) else {
            return Ok(Body::default());
        };
        let bytes =
            seal::unseal(&self.key, sealed, &compartment.sealed_as()).map_err(|seal::Shut| {
                Error::Damaged {
                    what: format!(
                        "the compartment {compartment} does not open with this vault's key"
                    ),
                }
            })?;
        Body::read(bytes.expose_secret())
    }

    /// Keep `body` as the content of `compartment`, in place of the one it
    /// held: sealed afresh, and its line replaced -- or taken away, for a
    /// body of no entry. The new body's name, which the write is recorded
    /// by; none where the compartment is taken away.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce a nonce.
    pub fn keep(
        &mut self,
        compartment: &Compartment,
        body: &Body,
    ) -> Result<Option<BodyName>, Error> {
        if body.is_empty() {
            self.compartments.remove(compartment);
            return Ok(None);
        }
        let sealed = seal::seal(
            &self.key,
            body.bytes().expose_secret(),
            &compartment.sealed_as(),
        )?;
        let named = BodyName::of(compartment, &sealed);
        self.compartments.insert(compartment.clone(), sealed);
        Ok(Some(named))
    }

    /// Encrypt the key to `administrator` too: an administrator admitted.
    /// Nothing else of the file changes.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where it cannot be encrypted to the key.
    pub fn admit(&mut self, administrator: &PublicKey) -> Result<(), Error> {
        let stanza = recipient::wrap(administrator, &self.key).map_err(|error| said(&error))?;
        self.recipients.insert(administrator.fingerprint(), stanza);
        Ok(())
    }

    /// The same entries under a new key, encrypted to `administrators` and
    /// to nobody else: what follows an administrator's removal. Whoever held
    /// the old key -- in a copy of the file, in the repository's history --
    /// opens nothing written after it.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] where an entry does not open, [`Error::Unusable`]
    /// for no administrator, or randomness the machine cannot produce.
    pub fn rekeyed(&self, administrators: &[PublicKey]) -> Result<Self, Error> {
        let mut vault = Self {
            key: new_key()?,
            recipients: BTreeMap::new(),
            anchor: None,
            entries: BTreeMap::new(),
            compartments: BTreeMap::new(),
        };
        for (name, entry) in &self.entries {
            vault.kept(name, &self.get(name)?, entry.generated)?;
        }
        for compartment in self.compartments.keys() {
            vault.keep(compartment, &self.compartment(compartment)?)?;
        }
        if let Some(anchor) = self.anchor()? {
            vault.anchored(&anchor)?;
        }
        vault.encrypted_to(administrators)?;
        Ok(vault)
    }

    /// The vault as it is written down: its recipients in the order of
    /// their fingerprints, its entries in the order of their names, and the
    /// seal over every line, made afresh.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce a nonce for the
    /// seal.
    pub fn written(&self) -> Result<String, Error> {
        let mut out = format!("{MAGIC}\n");
        for (fingerprint, stanza) in &self.recipients {
            for part in [
                RECIPIENT,
                fingerprint,
                " ",
                &atomos_cryptography::base64::encode_unpadded(&stanza.share),
                " ",
                &atomos_cryptography::base64::encode_unpadded(&stanza.body),
                "\n",
            ] {
                out.push_str(part);
            }
        }
        if let Some(anchor) = &self.anchor {
            out.push_str(ANCHOR);
            out.push_str(&atomos_cryptography::base64::encode_unpadded(anchor));
            out.push('\n');
        }
        for (name, entry) in &self.entries {
            out.push_str(name);
            out.push(format::SEPARATOR);
            out.push_str(&atomos_cryptography::base64::encode_unpadded(&entry.sealed));
            if entry.generated {
                out.push(format::SEPARATOR);
                out.push_str(GENERATED);
            }
            out.push('\n');
        }
        for (compartment, sealed) in &self.compartments {
            for part in [
                COMPARTMENT,
                &compartment.name(),
                " ",
                &atomos_cryptography::base64::encode_unpadded(sealed),
                "\n",
            ] {
                out.push_str(part);
            }
        }
        let sealed = seal::seal(&self.key, &[], &format::covered(&out))?;
        Ok(format::with_seal(out, &sealed))
    }

    /// Its key encrypted to every one of `administrators`.
    fn encrypted_to(&mut self, administrators: &[PublicKey]) -> Result<(), Error> {
        if administrators.is_empty() {
            return Err(Error::Unusable {
                what: "a vault is encrypted to its administrators, and there is none: \
                       `atomos admin init` makes the first"
                    .to_owned(),
            });
        }
        for administrator in administrators {
            self.admit(administrator)?;
        }
        Ok(())
    }
}

/// What a key could not do, as the vault says it.
fn said(error: &crate::administrator::Error) -> Error {
    Error::Unusable {
        what: error.to_string(),
    }
}

/// A key of the project's vault nobody has seen, made in its box.
fn new_key() -> Result<SecretBox<[u8; KEY]>, Error> {
    Ok(random::key(KeyKind::ProjectVault)?)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the format's own tests seal a vault to read it back, and write no file"
)]
mod tests {
    use atomos_secret::SecretBox;

    use super::{Anchor, MAGIC, Vault, read, said, seal};
    use crate::Error;
    use crate::administrator::PrivateKey;

    fn secret(text: &str) -> SecretBox<Vec<u8>> {
        SecretBox::new(Box::new(text.as_bytes().to_vec()))
    }

    fn keys(count: usize) -> Vec<PrivateKey> {
        (0..count)
            .map(|_| PrivateKey::generate().expect("a key"))
            .collect()
    }

    fn public(keys: &[PrivateKey]) -> Vec<crate::administrator::PublicKey> {
        keys.iter()
            .map(|key| key.public().expect("public"))
            .collect()
    }

    /// Verifies: REQ-VAULT-168, REQ-VAULT-173. Technique: partition. Oracle: specification.
    #[test]
    fn every_administrator_opens_the_vault_with_their_own_key() {
        let admins = keys(2);
        let outsider = keys(1);
        let mut vault = Vault::create(&public(&admins)).expect("made");
        vault.put("pppoe-isp", &secret("line")).expect("put");
        vault
            .put_generated("database", &secret("random"))
            .expect("put");
        let written = vault.written().expect("written");
        assert!(written.starts_with(&format!("{MAGIC}\nrecipient SHA256:")));
        assert!(written.contains("\tgenerated\n"));
        for admin in &admins {
            let opened = Vault::open(&written, admin).expect("it opens");
            assert_eq!(
                opened
                    .get("pppoe-isp")
                    .expect("held")
                    .expose_secret()
                    .as_slice(),
                b"line"
            );
            assert!(opened.is_generated("database"));
            assert!(!opened.is_generated("pppoe-isp"));
        }
        let refused = Vault::open(&written, &outsider[0]).expect_err("not theirs");
        assert!(
            matches!(&refused, Error::Recipient { fingerprint } if fingerprint.starts_with("SHA256:"))
        );
        // Read without a key: the names, the recipients, which atomos made.
        let sealed = read(&written).expect("read");
        assert_eq!(
            sealed.names().collect::<Vec<_>>(),
            ["database", "pppoe-isp"]
        );
        assert_eq!(sealed.recipients().count(), 2);
        assert!(sealed.is_generated("database"));
        assert!(!sealed.is_generated("missing"));
        assert!(format!("{vault:?}").contains("entries: 2"));
    }

    /// Verifies: REQ-VAULT-174. Technique: partition. Oracle: specification.
    #[test]
    fn an_administrator_admitted_is_a_line_more_and_nothing_else_changes() {
        let admins = keys(2);
        let mut vault = Vault::create(&public(&admins[..1])).expect("made");
        vault.put("tsig", &secret("zone")).expect("put");
        let before = vault.written().expect("written");
        vault
            .admit(&admins[1].public().expect("public"))
            .expect("admitted");
        let after = vault.written().expect("written");
        let entry = |text: &str| {
            text.lines()
                .find(|line| line.starts_with("tsig\t"))
                .map(str::to_owned)
        };
        assert_eq!(entry(&before), entry(&after));
        assert_eq!(after.lines().count(), before.lines().count() + 1);
        assert!(
            Vault::open(&after, &admins[1])
                .expect("theirs now")
                .holds("tsig")
        );
        assert_eq!(
            Vault::open(&after, &admins[0])
                .expect("still")
                .recipients()
                .count(),
            2
        );
    }

    /// Verifies: REQ-VAULT-175. Technique: partition. Oracle: specification.
    #[test]
    fn an_administrator_removed_opens_nothing_written_after() {
        let admins = keys(2);
        let mut vault = Vault::create(&public(&admins)).expect("made");
        vault.put("tsig", &secret("zone")).expect("put");
        vault
            .put_generated("database", &secret("random"))
            .expect("put");
        let rekeyed = vault.rekeyed(&public(&admins[..1])).expect("rekeyed");
        let written = rekeyed.written().expect("written");
        assert!(matches!(
            Vault::open(&written, &admins[1]),
            Err(Error::Recipient { .. })
        ));
        let opened = Vault::open(&written, &admins[0]).expect("the one who stays");
        assert_eq!(opened.names().collect::<Vec<_>>(), ["database", "tsig"]);
        assert!(opened.is_generated("database"));
        // A new key: the old one's lines open nothing of the new file.
        let old = vault.written().expect("written");
        let old_line = old.lines().nth(1).expect("a recipient").to_owned();
        let mut forged: Vec<String> = written.lines().map(str::to_owned).collect();
        forged.insert(1, old_line);
        let forged = forged.join("\n") + "\n";
        assert!(Vault::open(&forged, &admins[1]).is_err());
        assert!(matches!(
            rekeyed.rekeyed(&[]),
            Err(Error::Unusable { what }) if what.contains("admin init")
        ));
    }

    /// Verifies: REQ-VAULT-173, REQ-VAULT-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_vault_with_a_line_changed_opens_nothing() {
        let admins = keys(1);
        let mut vault = Vault::create(&public(&admins)).expect("made");
        vault.put("tsig", &secret("zone")).expect("put");
        vault.put("isp", &secret("line")).expect("put");
        let written = vault.written().expect("written");
        let without: String = written
            .lines()
            .filter(|line| !line.starts_with("isp\t"))
            .flat_map(|line| [line, "\n"])
            .collect();
        assert!(matches!(
            Vault::open(&without, &admins[0]),
            Err(Error::Unsealed)
        ));
        // A recipient line whose key does not open.
        let mut lines: Vec<String> = written.lines().map(str::to_owned).collect();
        let words: Vec<&str> = lines[1].split(' ').collect();
        let other = Vault::create(&public(&keys(1))).expect("another");
        let other_written = other.written().expect("written");
        let other_body = other_written
            .lines()
            .nth(1)
            .and_then(|line| line.split(' ').nth(3))
            .expect("a body")
            .to_owned();
        lines[1] = format!("{} {} {} {other_body}", words[0], words[1], words[2]);
        let swapped = lines.join("\n") + "\n";
        assert!(matches!(
            Vault::open(&swapped, &admins[0]),
            Err(Error::Damaged { what }) if what.contains("does not open")
        ));
        // An entry sealed with another key.
        let mut opened = Vault::open(&written, &admins[0]).expect("opens");
        opened.entries.get_mut("tsig").expect("held").sealed = vec![0; 40];
        assert!(matches!(opened.get("tsig"), Err(Error::Damaged { .. })));
        assert!(matches!(opened.get("nothing"), Err(Error::Missing { .. })));
        assert!(opened.remove("isp"));
        assert!(!opened.remove("isp"));
    }

    /// Verifies: REQ-VAULT-173, REQ-VAULT-38, REQ-VAULT-39. Technique: syntax.
    /// Oracle: specification.
    #[test]
    fn what_is_no_project_vault_says_what_about_it_is_not() {
        let admins = keys(1);
        let vault = Vault::create(&public(&admins)).expect("made");
        let good = vault.written().expect("written");
        let recipient = good.lines().nth(1).expect("a recipient").to_owned();
        let seal = good.lines().last().expect("the seal").to_owned();
        for (text, said) in [
            (String::new(), "first line"),
            ("atomos vault?\n".to_owned(), "first line"),
            (format!("{MAGIC}\n{seal}\nmore\n"), "after the seal"),
            (format!("{MAGIC}\nsealed !!\n"), "seal is not base64"),
            (
                format!("{MAGIC}\nisp\tAAAA\n{recipient}\n{seal}\n"),
                "after an entry",
            ),
            (
                format!("{MAGIC}\nrecipient SHA256:x y\n{seal}\n"),
                "fingerprint, the share",
            ),
            (
                format!("{MAGIC}\nrecipient MD5:x y z\n{seal}\n"),
                "not a key's fingerprint",
            ),
            (
                format!("{MAGIC}\nrecipient SHA256:x !! z\n{seal}\n"),
                "not base64",
            ),
            (
                format!("{MAGIC}\n{recipient}\n{recipient}\n{seal}\n"),
                "twice",
            ),
            (
                format!("{MAGIC}\n{recipient}\nno tab here\n{seal}\n"),
                "neither a recipient",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\tmade\n{seal}\n"),
                "other than",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\t!!\n{seal}\n"),
                "is not base64",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\nisp\tAAAA\n{seal}\n"),
                "in it twice",
            ),
            (format!("{MAGIC}\n{recipient}\n"), "ends with its seal"),
            (format!("{MAGIC}\n{seal}\n"), "encrypted to nobody"),
        ] {
            let refused = read(&text).expect_err(said);
            assert!(
                matches!(&refused, Error::Damaged { what } if what.contains(said)),
                "{said}: {}",
                atomos_error::said(&refused)
            );
        }
        assert!(matches!(
            read(&format!("{MAGIC}\n{recipient}\nNOT A NAME\tAAAA\n{seal}\n")),
            Err(Error::Name { .. })
        ));
        assert!(matches!(Vault::create(&[]), Err(Error::Unusable { .. })));
    }

    /// Verifies: REQ-VAULT-182. Technique: partition. Oracle: specification.
    #[test]
    fn a_vault_sealed_under_a_passphrase_is_refused_as_a_former_form_and_not_as_damage() {
        // The form a project's vault had before decision 0057: a machine's,
        // sealed under a passphrase. Said for what it is, with decision 0082
        // and what to do, whatever it holds and opened by nothing.
        let mut machine = crate::Vault::create(
            &SecretBox::new(Box::from("a passphrase")),
            atomos_cryptography::password::Cost::FLOOR,
        )
        .expect("made");
        machine.put("isp", &secret("line")).expect("put");
        let written = machine.written().expect("written");
        let refused = read(&written).expect_err("not a project's vault");
        assert!(matches!(refused, Error::PassphraseForm), "{refused:?}");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("decision 0082")
                && said.contains("move it away")
                && said.contains("`atomos vault init`")
                && !said.contains("not a vault that can be read"),
            "{said}"
        );
        let admins = keys(1);
        assert!(matches!(
            Vault::open(&written, &admins[0]),
            Err(Error::PassphraseForm)
        ));
    }

    /// Verifies: REQ-VAULT-249. Technique: partition. Oracle: specification.
    #[test]
    fn a_compartment_is_kept_sealed_whole_and_opens_only_where_it_was_kept() {
        // State transition: none, kept, rewritten, rekeyed, taken away.
        use crate::compartment::{Body, Compartment};

        let admins = keys(2);
        let mut vault = Vault::create(&public(&admins[..1])).expect("made");
        vault.put("pppoe-isp", &secret("line")).expect("put");
        let machine = Compartment::machine("gw01").expect("a machine's");
        assert!(vault.compartment(&machine).expect("none").is_empty());
        let mut body = Body::default();
        body.put("passphrase", b"the machine's").expect("put");
        let first = vault.keep(&machine, &body).expect("kept").expect("a body");
        let other = Compartment::machine("fw01").expect("a machine's");
        let mut others = Body::default();
        others.put("vault", b"the other machine's").expect("put");
        vault.keep(&other, &others).expect("kept");
        // Sealed afresh at every write: another body, of the same content.
        let second = vault.keep(&machine, &body).expect("kept").expect("a body");
        assert_ne!(first, second);
        let written = vault.written().expect("written");
        assert!(
            written.contains("\ncompartment machines/gw01 "),
            "{written}"
        );
        assert!(
            !written.contains("passphrase") && !written.contains("other machine"),
            "a compartment's names are sealed with its values: {written}"
        );
        let sealed = read(&written).expect("read");
        assert_eq!(
            sealed.compartments().collect::<Vec<_>>(),
            [&other, &machine]
        );
        assert_eq!(sealed.names().collect::<Vec<_>>(), ["pppoe-isp"]);
        let opened = Vault::open(&written, &admins[0]).expect("it opens");
        assert_eq!(opened.compartments().count(), 2);
        assert_eq!(
            opened
                .compartment(&machine)
                .expect("open")
                .get("passphrase")
                .expect("held")
                .expose_secret(),
            b"the machine's"
        );
        assert!(format!("{opened:?}").contains("machine: \"gw01\""));
        // Through a new key, for those who stay.
        let rekeyed = opened.rekeyed(&public(&admins[1..])).expect("rekeyed");
        let again = Vault::open(&rekeyed.written().expect("written"), &admins[1]).expect("opens");
        assert!(again.compartment(&other).expect("open").holds("vault"));
        // A body of no entry is no line.
        let mut emptied = again;
        assert!(
            emptied
                .keep(&machine, &Body::default())
                .expect("kept")
                .is_none()
        );
        assert_eq!(emptied.compartments().collect::<Vec<_>>(), [&other]);
    }

    #[test]
    fn a_body_moved_to_another_compartment_or_vault_does_not_open_there() {
        use crate::compartment::{Body, Compartment};

        let admins = keys(1);
        let mut vault = Vault::create(&public(&admins)).expect("made");
        let mut body = Body::default();
        body.put("passphrase", b"the machine's").expect("put");
        let (first, second) = (
            Compartment::machine("first").expect("a machine's"),
            Compartment::machine("second").expect("a machine's"),
        );
        vault.keep(&first, &body).expect("kept");
        let moved = vault.compartments.get(&first).expect("sealed").clone();
        vault.compartments.insert(second.clone(), moved.clone());
        let refused = vault
            .compartment(&second)
            .expect_err("sealed for the first");
        assert!(
            matches!(&refused, Error::Damaged { what }
                if what.contains("compartment machines/second does not open")),
            "{refused:?}"
        );
        let mut other = Vault::create(&public(&admins)).expect("made");
        other.compartments.insert(first.clone(), moved);
        assert!(matches!(
            other.compartment(&first),
            Err(Error::Damaged { .. })
        ));
        // A body sealed whole that opens to no body.
        let unread = seal::seal(&vault.key, &[9], &first.sealed_as()).expect("sealed");
        vault.compartments.insert(first.clone(), unread);
        assert!(
            matches!(vault.compartment(&first), Err(Error::Damaged { what })
            if what.contains("a compartment's body ends inside a name"))
        );
    }

    #[test]
    fn a_compartment_s_line_out_of_its_place_or_unread_is_no_vault() {
        let recipient = "recipient SHA256:x AAAA AAAA";
        let seal = "sealed AAAA";
        let line = "compartment machines/gw AAAA";
        for (text, said) in [
            (
                format!("{MAGIC}\n{recipient}\ncompartment machines/gw\n{seal}\n"),
                "not a name and a sealed body",
            ),
            (
                format!("{MAGIC}\n{recipient}\ncompartment keys AAAA\n{seal}\n"),
                "no compartment's name",
            ),
            (
                format!("{MAGIC}\n{recipient}\ncompartment machines/gw !!\n{seal}\n"),
                "the compartment machines/gw's body is not base64",
            ),
            (
                format!("{MAGIC}\n{recipient}\n{line}\n{line}\n{seal}\n"),
                "the compartment machines/gw is in it twice",
            ),
            (
                format!("{MAGIC}\n{recipient}\ncompartment machines/gw AAAA\nisp\tAAAA\n{seal}\n"),
                "the compartments come last",
            ),
        ] {
            let refused = read(&text).expect_err(said);
            assert!(
                matches!(&refused, Error::Damaged { what } if what.contains(said)),
                "{said}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    #[test]
    fn what_a_key_could_not_do_is_said_as_it_said_it() {
        let error = said(&crate::administrator::Error::Passphrase);
        assert!(matches!(&error, Error::Unusable { what } if what.contains("passphrase")));
    }

    mod properties {
        //! The reader against text nobody wrote (§7: every parser boundary).

        use proptest::prelude::*;

        use crate::project::{MAGIC, read};

        fn line() -> impl Strategy<Value = String> {
            prop_oneof![
                Just(MAGIC.to_owned()),
                "recipient SHA256:[A-Za-z0-9+/]{0,8} [A-Za-z0-9+/]{0,8} [A-Za-z0-9+/]{0,8}",
                "sealed [A-Za-z0-9+/]{0,40}",
                "[a-z0-9_-]{0,12}\t[A-Za-z0-9+/]{0,40}(\tgenerated)?",
                ".{0,40}",
            ]
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Verifies: REQ-VAULT-39. Technique: property. Oracle: invariant (no panic).
            #[test]
            fn any_text_is_a_project_vault_or_refused(
                lines in prop::collection::vec(line(), 0..8)
            ) {
                let _ = read(&lines.join("\n"));
            }

            /// Verifies: REQ-VAULT-178. Technique: property. Oracle: relation (a round trip).
            #[test]
            fn every_anchor_reads_back_as_it_was_written(
                founder in proptest::option::of("SHA256:[A-Za-z0-9+/]{1,8}"),
                administrators in prop::collection::btree_set("SHA256:[A-Za-z0-9+/]{1,8}", 0..4),
                appointed in prop::collection::btree_map(
                    "SHA256:[A-Za-z0-9+/]{1,8}",
                    "[a-z]{1,6}(: [a-z@. ]{1,12})?(; [a-z]{1,6}: [a-z ]{1,12}){0,3}",
                    0..4,
                ),
                recovery in proptest::option::of(("SHA256:[A-Za-z0-9+/]{1,8}", 0..9usize)),
            ) {
                let anchor = crate::project::Anchor {
                    founder,
                    administrators,
                    appointed,
                    recovery,
                };
                prop_assert_eq!(crate::project::Anchor::read(&anchor.lines()).ok(), Some(anchor));
            }
        }
    }

    fn anchor_of(keys: &[PrivateKey], recovery: &PrivateKey, generation: usize) -> Anchor {
        let fingerprints: Vec<String> = keys
            .iter()
            .map(|key| key.public().expect("public").fingerprint())
            .collect();
        Anchor {
            founder: Some(fingerprints[0].clone()),
            administrators: fingerprints.into_iter().collect(),
            appointed: [(
                "SHA256:scoped".to_owned(),
                "mail: anna@example.org; external: yes; right: lock sites berlin".to_owned(),
            )]
            .into_iter()
            .collect(),
            recovery: Some((recovery.public().expect("public").fingerprint(), generation)),
        }
    }

    /// Verifies: REQ-VAULT-178, REQ-VAULT-175. Technique: scenario. Oracle: specification.
    #[test]
    fn the_anchor_is_kept_sealed_through_a_rewrite_and_a_new_key() {
        let held = keys(2);
        let recovery = PrivateKey::generate().expect("a key");
        let publics: Vec<_> = held
            .iter()
            .map(|key| key.public().expect("public"))
            .collect();
        let mut vault = Vault::create(&publics).expect("made");
        vault.put("isp", &secret("hunter2")).expect("put");
        // One made and not anchored yet reads as one that keeps none.
        let before = vault.written().expect("written");
        assert_eq!(
            Vault::open(&before, &held[0])
                .expect("opens")
                .anchor()
                .expect("reads"),
            None
        );
        let anchor = anchor_of(&held, &recovery, 2);
        vault.anchored(&anchor).expect("anchored");
        let written = vault.written().expect("written");
        assert!(
            written
                .lines()
                .nth(3)
                .expect("a line")
                .starts_with("anchor "),
            "{written}"
        );
        let opened = Vault::open(&written, &held[1]).expect("opens");
        assert_eq!(opened.anchor().expect("reads"), Some(anchor.clone()));
        assert_eq!(opened.get("isp").expect("held").expose_secret(), b"hunter2");
        // Under a new key, for fewer, it is kept as it was.
        let rekeyed = opened.rekeyed(&publics[..1]).expect("rekeyed");
        let again = Vault::open(&rekeyed.written().expect("written"), &held[0]).expect("opens");
        assert_eq!(again.anchor().expect("reads"), Some(anchor.clone()));
        // Its line changed is a vault unsealed.
        let changed = written.replacen("anchor ", "anchor A", 1);
        assert!(matches!(
            Vault::open(&changed, &held[0]),
            Err(Error::Unsealed | Error::Damaged { .. })
        ));
        assert_eq!(anchor.differences(&anchor), Vec::<String>::new());
    }

    /// Verifies: REQ-VAULT-178. Technique: syntax. Oracle: specification.
    #[test]
    fn an_anchor_out_of_its_place_or_twice_is_no_vault() {
        let held = keys(1);
        let public = held[0].public().expect("public");
        let mut vault = Vault::create(std::slice::from_ref(&public)).expect("made");
        vault.put("isp", &secret("hunter2")).expect("put");
        vault.anchored(&Anchor::default()).expect("anchored");
        let written = vault.written().expect("written");
        let lines: Vec<&str> = written.lines().collect();
        let (recipient, anchor, entry) = (lines[1], lines[2], lines[3]);
        for (shuffled, said) in [
            (
                vec![MAGIC, anchor, recipient, entry],
                "every recipient comes first",
            ),
            (
                vec![MAGIC, recipient, entry, anchor],
                "between the recipients",
            ),
            (
                vec![MAGIC, recipient, anchor, anchor, entry],
                "between the recipients",
            ),
            (vec![MAGIC, recipient, "anchor !!", entry], "not base64"),
        ] {
            let text = format!("{}\nsealed AAAA\n", shuffled.join("\n"));
            let error = read(&text).expect_err("refused");
            assert!(
                error.to_string().contains(said),
                "{said}: {}",
                atomos_error::said(&error)
            );
        }
    }

    /// Verifies: REQ-VAULT-178. Technique: syntax, decision-table. Oracle: specification.
    #[test]
    fn an_anchor_reads_only_what_it_writes_and_says_each_difference() {
        let written = "founder a\nadministrator a\nadministrator b\nappointed d right: lock\n\
                       recovery r 1\n";
        let anchor = Anchor::read(written).expect("reads");
        assert_eq!(
            anchor,
            Anchor {
                founder: Some("a".to_owned()),
                administrators: ["a", "b"].map(str::to_owned).into_iter().collect(),
                appointed: [("d".to_owned(), "right: lock".to_owned())]
                    .into_iter()
                    .collect(),
                recovery: Some(("r".to_owned(), 1)),
            }
        );
        assert_eq!(anchor.lines(), written);
        for wrong in [
            "founder a\nfounder b\n",
            "administrator a\nadministrator a\n",
            "appointed d\n",
            "appointed  right: lock\n",
            "appointed d \n",
            "appointed d right: lock\nappointed d right: full\n",
            "recovery r one\n",
            "recovery r 1\nrecovery r 2\n",
            "somebody a\n",
        ] {
            assert!(Anchor::read(wrong).is_err(), "{wrong}");
        }
        let kept = Anchor::read("founder a\nadministrator a\nadministrator b\nrecovery r 1\n")
            .expect("reads");
        let said = Anchor::read("founder c\nadministrator a\nadministrator c\nrecovery r 0\n")
            .expect("reads");
        let differences = kept.differences(&said);
        assert_eq!(differences.len(), 4, "{differences:?}");
        assert!(
            differences[0].contains("keeps a, the project's file says c")
                && differences[1].contains("c, whom the project's file admits")
                && differences[2].contains("b, whom the vault admits")
                && differences[3].contains(
                    "r, replaced 1 time(s), the project's file says r, \
                                             replaced 0 time(s)"
                ),
            "{differences:?}"
        );
        let none = Anchor::default().differences(&kept);
        assert!(
            none[0].contains("keeps none") && none.last().expect("one").contains("keeps none"),
            "{none:?}"
        );
    }

    /// Verifies: REQ-VAULT-178. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_appointment_put_back_or_widened_differs_and_one_removed_does_not() {
        let kept =
            Anchor::read("administrator a\nappointed d right: diagnostics\n").expect("reads");
        // Removed by themselves: the file lacks them, and nothing is granted.
        let removed = Anchor::read("administrator a\n").expect("reads");
        assert_eq!(kept.differences(&removed), Vec::<String>::new());
        // Their admission of before put back, wider than the vault keeps it.
        let widened = Anchor::read("administrator a\nappointed d right: rollout\n").expect("reads");
        let differences = kept.differences(&widened);
        assert!(
            differences.len() == 1
                && differences[0].contains("keeps them appointed as \"right: diagnostics\"")
                && differences[0].contains("says \"right: rollout\""),
            "{differences:?}"
        );
        // One the vault never kept, or removed by an owner who wrote it.
        let differences = removed.differences(&kept);
        assert!(
            differences.len() == 1
                && differences[0]
                    .contains("d, appointed as \"right: diagnostics\" by the project's file"),
            "{differences:?}"
        );
    }

    /// Verifies: REQ-VAULT-178. Technique: partition. Oracle: specification.
    #[test]
    fn an_anchor_that_does_not_open_or_is_no_text_is_damaged() {
        let held = keys(1);
        let public = held[0].public().expect("public");
        let mut vault = Vault::create(std::slice::from_ref(&public)).expect("made");
        vault.anchor = Some(vec![0; 40]);
        assert!(matches!(vault.anchor(), Err(Error::Damaged { .. })));
        vault.anchor = Some(
            atomos_cryptography::seal::seal(&vault.key, &[0xff, 0xfe], super::ANCHORED)
                .expect("sealed"),
        );
        let error = vault.anchor().expect_err("no text");
        assert!(
            error.to_string().contains("not text"),
            "{}",
            atomos_error::said(&error)
        );
        vault.anchor = Some(
            atomos_cryptography::seal::seal(&vault.key, b"nobody\n", super::ANCHORED)
                .expect("sealed"),
        );
        assert!(vault.anchor().is_err());
    }

    #[test]
    fn each_kind_the_project_s_vault_keeps_reads_back_from_it_as_it_was_made() {
        // Verifies: M4.62 (keykinds' brief, item 3: "per kind, a generated
        // key round-trips through its home's reader"), for the kinds kept
        // in the project's vault as its entries; an administrator's own key
        // round-trips through its key file in the administrator's tests.
        // Class: P.
        // Technique: property over every kind kept as an entry of the vault
        // (oracle: the entry read back from the written vault is the bytes
        // made; a private key read from them has the made key's public
        // half, and the kind's algorithm).
        use atomos_cryptography::key::PrivateKey as Key;
        use atomos_cryptography::policy::keys::{Algorithm, Home, KeyKind, Place};
        use atomos_cryptography::random;

        let admins = keys(1);
        let mut vault = Vault::create(&public(&admins)).expect("made");
        let kept: Vec<KeyKind> = KeyKind::ALL
            .into_iter()
            .filter(|kind| kind.row().home == Home::Vault)
            .filter(|kind| kind.row().kept.contains(&Place::ProjectVault))
            .filter(|kind| *kind != KeyKind::ProjectVault)
            .collect();
        assert_eq!(
            kept,
            [
                KeyKind::InternalRoot,
                KeyKind::ClusterAuthority,
                KeyKind::ClusterServiceAccount,
                KeyKind::ClusterToken,
                KeyKind::SshHostAuthority
            ]
        );
        let mut made = Vec::new();
        for kind in kept {
            let (bytes, public) = match kind.algorithm() {
                Some(Algorithm::Key(_)) => {
                    let key = Key::made(kind).expect("made");
                    let pem = key.pem().expect("written");
                    (
                        pem.expose_secret().as_bytes().to_vec(),
                        Some(key.public().expect("public")),
                    )
                }
                Some(Algorithm::Symmetric(_)) => (
                    random::key(kind).expect("made").expose_secret().to_vec(),
                    None,
                ),
                algorithm => panic!("{kind:?}: {algorithm:?}"),
            };
            let name = kind.word().replace('-', "_");
            vault
                .put(&name, &SecretBox::new(Box::new(bytes.clone())))
                .expect("kept");
            made.push((kind, name, bytes, public));
        }
        let written = vault.written().expect("written");
        let opened = Vault::open(&written, &admins[0]).expect("opened");
        for (kind, name, bytes, public) in made {
            let read = opened.get(&name).expect("read back");
            assert_eq!(read.expose_secret(), &bytes, "{kind:?}");
            if let Some(public) = public {
                let key = Key::read_pem(read.expose_secret()).expect("a key");
                assert!(public.is_public_half_of(&key), "{kind:?}");
                assert_eq!(key.kind().map(Algorithm::Key), kind.algorithm(), "{kind:?}");
            }
        }
    }
}
