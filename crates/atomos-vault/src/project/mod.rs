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
//! shop-key\t4Rt…\tgenerated active@1767…  <- its first generation, active since
//! shop-key#2\tq8W…\tgenerated staged@17…  <- its second, staged since
//! open entry pppoe-isp 1 1767… SHA256:… bea <- open since one who read it left
//! compartment machines/gw01 Zp2…         <- a compartment, its body sealed
//! sealed 8kQw…                            <- every line above, sealed
//! ```
//!
//! The private keys the project keeps are in its compartments
//! ([`crate::compartment`], Q-489): each machine's own. Nothing else keeps
//! them.
//!
//! **Generations** ([`crate::generation`], roadmap M5.37): every value an
//! entry holds is a generation of it. Its first is written under the
//! entry's name alone, every later one under the name and its number,
//! `<name>#<generation>`; each value is sealed bound to its line's name, so
//! that a value moved to another generation's line opens no more. After
//! the value, a line says `generated` where atomos made it, and the
//! generation's state where it is not active or its age is known:
//! `staged@<instant>`, `active@<instant>`, `superseded@<instant>`, the
//! instant in seconds since the Unix epoch. An entry keeps one generation,
//! or two while a rotation overlaps them, in one of the three shapes
//! [`Generations`] has; a retired generation has no line, and its number
//! is never given again while the entry is kept.
//!
//! An administrator added is one line more, and nothing else changes. An
//! administrator removed takes the key with them: the vault is sealed again
//! under a new one, for those who stay -- and what the one who left could
//! read before is what [`Vault::rekeyed`]'s caller makes anew, or keeps
//! open in the vault's record of what departures left open
//! ([`crate::departure`]) until it is done.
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
use atomos_secret::{Buffer, SecretBox};

use crate::administrator::recipient::{self, KEY, Stanza};
use crate::administrator::{PrivateKey, PublicKey};
use crate::compartment::{Body, BodyName, Compartment};
use crate::departure::{self, Open, Record, Subject};
use crate::format::{self, Error};
use crate::generation::{Delivered, Generation, Generations, Instant, Kept, Refusal, State};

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

/// What the line of an entry a person put in and took out says after its
/// value: kept sealed, out of sight, until its name is set again or it is
/// forgotten as used nowhere ([`Vault::forget`]) -- where it is used, it
/// holds still, and a departure lists it.
const REMOVED: &str = "removed";

/// What parts an entry's name from a later generation's number on its
/// line: a character no entry's name has.
const NUMBERED: char = '#';

/// What parts a generation's state from the instant it entered it.
const SINCE: char = '@';

/// One entry, sealed: its generations, each one's value, and whether atomos
/// made it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    /// Its generations.
    generations: Generations,
    /// Each generation's value, sealed with the vault's key and bound to
    /// its line's name ([`line_name`]): one for each the generations keep.
    sealed: BTreeMap<Generation, Vec<u8>>,
    /// Whether atomos made the value rather than a person: what can be made
    /// again by itself when it has to change.
    generated: bool,
}

/// The name the line of `generation` of the entry `name` is written under,
/// and its value sealed bound to: the entry's name for its first, and the
/// name and the number after [`NUMBERED`] for every later one.
fn line_name(name: &str, generation: Generation) -> String {
    if generation == Generation::FIRST {
        name.to_owned()
    } else {
        format!("{name}{NUMBERED}{generation}")
    }
}

/// Entries by their names.
type Entries = BTreeMap<String, Entry>;

/// One line of an entry, as it is read: before its entry is whole.
struct Line {
    /// Its generation, its state and since when.
    kept: Kept,
    /// Its value, sealed.
    sealed: Vec<u8>,
    /// Whether it says atomos made it.
    generated: bool,
    /// Whether it says a person took it out ([`REMOVED`]).
    removed: bool,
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
    /// The entries a person put in and took out, by name ([`REMOVED`]).
    removed: BTreeMap<String, Entry>,
    /// What departures left open ([`crate::departure`]).
    open: Record,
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

    /// What departures left open, read in the clear as the names are --
    /// and as the file says them: the seal is checked only where the vault
    /// is opened.
    #[must_use]
    pub const fn left_open(&self) -> &Record {
        &self.open
    }

    /// The generations of the entry `name`, read in the clear as its
    /// name is: none for an entry it does not hold.
    #[must_use]
    pub fn generations(&self, name: &str) -> Option<Generations> {
        self.entries.get(name).map(|entry| entry.generations)
    }

    /// Each entry a person put in and took out, which holds still where it
    /// is used, with its generations: kept sealed until its name is set
    /// again or it is forgotten ([`Vault::remove`], [`Vault::forget`]).
    pub fn removed(&self) -> impl Iterator<Item = (&str, Generations)> {
        self.removed
            .iter()
            .map(|(name, entry)| (name.as_str(), entry.generations))
    }

    /// Where it and `other` hold apart, by the names that are in the clear
    /// (decision 0012) -- an entry's, or a compartment's as its line names it,
    /// `machines/<machine>` -- opening nothing: what each holds that the
    /// other lacks, and what both hold sealed otherwise.
    #[must_use]
    pub fn apart(&self, other: &Self) -> Apart {
        let (here, there) = (self.parts(), other.parts());
        let lacking = |of: &BTreeMap<String, Part<'_>>, in_: &BTreeMap<String, Part<'_>>| {
            of.keys()
                .filter(|name| !in_.contains_key(*name))
                .cloned()
                .collect()
        };
        Apart {
            only_here: lacking(&here, &there),
            only_there: lacking(&there, &here),
            otherwise: here
                .iter()
                .filter(|(name, held)| there.get(*name).is_some_and(|theirs| theirs != *held))
                .map(|(name, _)| name.clone())
                .collect(),
        }
    }

    /// Each part it holds by the name that is in the clear: an entry whole
    /// -- every generation's sealed value, its state, and whether atomos
    /// made it -- or a compartment's sealed body.
    fn parts(&self) -> BTreeMap<String, Part<'_>> {
        let entries = self
            .entries
            .iter()
            .map(|(name, entry)| (name.clone(), Part::Entry(entry)));
        let compartments = self
            .compartments
            .iter()
            .map(|(compartment, body)| (compartment.name(), Part::Compartment(body.as_slice())));
        entries.chain(compartments).collect()
    }
}

/// A part of a sealed vault as [`Sealed::apart`] compares it.
#[derive(PartialEq, Eq)]
enum Part<'sealed> {
    /// An entry, whole.
    Entry(&'sealed Entry),
    /// A compartment's sealed body.
    Compartment(&'sealed [u8]),
}

/// Where two vaults hold apart ([`Sealed::apart`]), each part by name, in
/// order: an entry's, or a compartment's, `machines/<machine>`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Apart {
    /// What the first holds and the second lacks.
    pub only_here: Vec<String>,
    /// What the second holds and the first lacks.
    pub only_there: Vec<String>,
    /// What both hold, sealed otherwise: a value written again, a
    /// generation added or moved to another state, made by atomos in one and
    /// put in by a person in the other, or every one of them where the two
    /// are sealed under other keys.
    pub otherwise: Vec<String>,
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
    let mut lines: BTreeMap<String, Vec<Line>> = BTreeMap::new();
    let mut open = Record::default();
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
        if after_the_entries(line, (&mut open, &mut compartments))? {
            continue;
        }
        if let Some(sealed) = line.strip_prefix(ANCHOR) {
            if !lines.is_empty() || anchor.is_some() {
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
            if !lines.is_empty() || anchor.is_some() {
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
        let number = recipients.len()
            + lines.values().map(Vec::len).sum::<usize>()
            + usize::from(anchor.is_some())
            + 2;
        let (name, read) = entry_line(line, number)?;
        beside_its_generations(&name, lines.entry(name.clone()).or_default(), read)?;
    }
    let (entries, removed) = entries_of(lines)?;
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
        removed,
        open,
        compartments,
        seal,
    })
}

/// The entries `lines` read, each whole: those it holds, and those a
/// person took out ([`REMOVED`]).
fn entries_of(lines: BTreeMap<String, Vec<Line>>) -> Result<(Entries, Entries), Error> {
    let (mut entries, mut removed) = (BTreeMap::new(), BTreeMap::new());
    for (name, read) in lines {
        let (entry, taken_out) = entry_of(&name, read)?;
        if taken_out {
            removed.insert(name, entry);
        } else {
            entries.insert(name, entry);
        }
    }
    Ok((entries, removed))
}

/// Whether `line` is of what comes after the entries -- an open thing's,
/// read into `open`, or a compartment's, read into `compartments`. Any
/// other line after one is refused: the open things come after the
/// entries, and the compartments last, before the seal.
fn after_the_entries(
    line: &str,
    (open, compartments): (&mut Record, &mut BTreeMap<Compartment, Vec<u8>>),
) -> Result<bool, Error> {
    let damaged = |what: String| Error::Damaged { what };
    if compartments.is_empty()
        && let Some(said) = line.strip_prefix(departure::OPEN)
    {
        if open.closings().next().is_some() {
            return Err(damaged(
                "an open thing's line comes after a closed one's, and the closed come after \
                 the open"
                    .to_owned(),
            ));
        }
        open.read_into(Open::read(said)?)?;
        return Ok(true);
    }
    if compartments.is_empty()
        && let Some(said) = line.strip_prefix(departure::CLOSED)
    {
        open.read_closing(departure::Closing::read(said)?)?;
        return Ok(true);
    }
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
    if !open.has_no_line() {
        return Err(damaged(
            "a line comes after an open or a closed thing's that is no compartment's, and the \
             open and the closed things come after the entries"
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

/// `read` kept with the other lines of its entry `name`, `generations`:
/// refused where one of them is its generation's already.
fn beside_its_generations(
    name: &str,
    generations: &mut Vec<Line>,
    read: Line,
) -> Result<(), Error> {
    if let Some(twice) = generations
        .iter()
        .find(|other| other.kept.generation == read.kept.generation)
    {
        return Err(Error::Damaged {
            what: format!(
                "generation {} of the entry {name:?} is in it twice",
                twice.kept.generation
            ),
        });
    }
    generations.push(read);
    Ok(())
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

/// An entry's line, the `number`th of the file: its entry's name, and the
/// generation it keeps.
fn entry_line(line: &str, number: usize) -> Result<(String, Line), Error> {
    let damaged = |what: String| Error::Damaged { what };
    let mut parts = line.split(format::SEPARATOR);
    let (Some(named), Some(sealed), marked, None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(damaged(format!(
            "line {number} is neither a recipient nor an entry"
        )));
    };
    let (name, generation) = match named.split_once(NUMBERED) {
        None => (named, Generation::FIRST),
        Some((name, number)) => {
            let generation = decimal(number)
                .and_then(Generation::of)
                .filter(|generation| *generation != Generation::FIRST)
                .ok_or_else(|| {
                    damaged(format!(
                        "the line {named:?} names no later generation of its entry: a first is \
                         written by the name alone, a later one by the name, {NUMBERED:?} and \
                         its number"
                    ))
                })?;
            (name, generation)
        }
    };
    crate::usable_name(name)?;
    let unsaid = |what: &str| {
        damaged(format!(
            "the line {named:?} says after its value {what}, where a line of a value atomos made \
             says {GENERATED:?}, then the generation's state and since when where it is not \
             active or its age is known -- `staged@<instant>`, `active@<instant>`, \
             `superseded@<instant>` -- and a person's says nothing, or {REMOVED:?} where it was \
             taken out"
        ))
    };
    let mut words = marked
        .map(|marked| marked.split(' '))
        .into_iter()
        .flatten()
        .peekable();
    let generated = words.next_if_eq(&GENERATED).is_some();
    let removed = !generated && words.next_if_eq(&REMOVED).is_some();
    let (state, since) = match words.next() {
        None => (State::Active, None),
        Some(said) if !generated => return Err(unsaid(&format!("{said:?}"))),
        Some(said) => {
            let (word, instant) = said
                .split_once(SINCE)
                .ok_or_else(|| unsaid(&format!("{said:?} with no instant")))?;
            let state = State::read(word).ok_or_else(|| unsaid(&format!("{word:?}")))?;
            let since =
                decimal(instant).ok_or_else(|| unsaid(&format!("the instant {instant:?}")))?;
            (state, Some(since))
        }
    };
    if let Some(more) = words.next() {
        return Err(unsaid(&format!("{more:?} more")));
    }
    let sealed = atomos_cryptography::base64::decode_unpadded(sealed)
        .map_err(|_| damaged(format!("the line {named:?} is not base64")))?;
    Ok((
        name.to_owned(),
        Line {
            kept: Kept {
                generation,
                state,
                since,
            },
            sealed,
            generated,
            removed,
        },
    ))
}

/// The number `text` writes in decimal, as a line writes it: digits alone,
/// no `0` before another.
pub(crate) fn decimal(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

/// The entry `name`'s lines, whole: its generations one of the shapes they
/// take, every line atomos's or none, and every line taken out or none --
/// and whether it was taken out.
fn entry_of(name: &str, lines: Vec<Line>) -> Result<(Entry, bool), Error> {
    let generated = lines.iter().any(|line| line.generated);
    let removed = lines.iter().any(|line| line.removed);
    for (differs, what) in [
        (
            lines.iter().any(|line| line.generated != generated),
            "that atomos made it",
        ),
        (
            lines.iter().any(|line| line.removed != removed),
            "that it was taken out",
        ),
    ] {
        if differs {
            return Err(Error::Damaged {
                what: format!("the entry {name:?} says on some of its lines, not all, {what}"),
            });
        }
    }
    let kept: Vec<Kept> = lines.iter().map(|line| line.kept).collect();
    let generations = Generations::read(&kept).map_err(|unshaped| Error::Damaged {
        what: format!("the entry {name:?}: {}", atomos_error::said(&unshaped)),
    })?;
    Ok((
        Entry {
            generations,
            sealed: lines
                .into_iter()
                .map(|line| (line.kept.generation, line.sealed))
                .collect(),
            generated,
        },
        removed,
    ))
}

/// What a generation's line says after its value: nothing for a person's
/// value; `generated` for one atomos made, and its state and since when
/// where its age is known -- for a value made for a workload alone, whose
/// generations overlap ([`Vault::put_made`]).
fn marks(kept: Kept, generated: bool) -> Option<String> {
    generated.then(|| match kept.since {
        None => GENERATED.to_owned(),
        Some(since) => format!("{GENERATED} {}{SINCE}{since}", kept.state.word()),
    })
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
    /// The entries a person put in and took out, sealed ([`Vault::remove`]).
    removed: BTreeMap<String, Entry>,
    /// What departures left open ([`crate::departure`]).
    open: Record,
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
            .field("removed", &self.removed.len())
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
            removed: BTreeMap::new(),
            open: Record::default(),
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
            removed: file.removed,
            open: file.open,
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
            String::from_utf8(lines.expose_secret().to_vec()).map_err(|_| Error::Damaged {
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

    /// The generations of the entry `name`: none for an entry it does not
    /// hold.
    #[must_use]
    pub fn generations(&self, name: &str) -> Option<Generations> {
        self.entries.get(name).map(|entry| entry.generations)
    }

    /// Each entry a person put in and took out, which holds still where it
    /// is used, with its generations: kept sealed until its name is set
    /// again or it is forgotten ([`Vault::remove`], [`Vault::forget`]).
    pub fn removed(&self) -> impl Iterator<Item = (&str, Generations)> {
        self.removed
            .iter()
            .map(|(name, entry)| (name.as_str(), entry.generations))
    }

    /// Put a secret a person gave in, or replace the one that is there: its
    /// next generation, the one before it gone.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name a vault cannot hold, [`Error::Rotation`]
    /// for an entry whose rotation by overlap is under way,
    /// [`Error::Unusable`] if the machine cannot produce a nonce.
    pub fn put(&mut self, name: &str, secret: &Buffer) -> Result<(), Error> {
        self.kept(name, secret, false, None).map(|_| ())
    }

    /// Put a secret atomos made in: what it can make again by itself when it
    /// has to change -- after an administrator left, above all.
    ///
    /// # Errors
    ///
    /// As [`Self::put`].
    pub fn put_generated(&mut self, name: &str, secret: &Buffer) -> Result<(), Error> {
        self.kept(name, secret, true, None).map(|_| ())
    }

    /// Put a secret atomos made for a workload in, active since `since`:
    /// its age bounds it, and it changes by overlapping generations
    /// ([`Self::stage`]). Where the entry is there, its value is replaced
    /// by the next generation, as [`Self::put`] replaces one.
    ///
    /// # Errors
    ///
    /// As [`Self::put`].
    pub fn put_made(
        &mut self,
        name: &str,
        secret: &Buffer,
        since: Instant,
    ) -> Result<Generation, Error> {
        self.kept(name, secret, true, Some(since))
    }

    /// The entry `name` of `other` put in whole, in place of any this vault
    /// holds by that name: every generation `other` keeps of it, sealed anew
    /// with this vault's key, with their states and whether atomos made it --
    /// what a vault put back is given again from a copy of it.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] where `other` holds no such entry,
    /// [`Error::Damaged`] where a generation of it does not open,
    /// [`Error::Unusable`] if the machine cannot produce a nonce.
    pub fn put_from(&mut self, other: &Self, name: &str) -> Result<(), Error> {
        let entry = other.entry(name)?;
        let mut sealed = BTreeMap::new();
        for generation in entry.sealed.keys() {
            let value = other.get_generation(name, *generation)?;
            sealed.insert(*generation, self.sealed(name, *generation, &value)?);
        }
        self.entries.insert(
            name.to_owned(),
            Entry {
                generations: entry.generations,
                sealed,
                generated: entry.generated,
            },
        );
        // Its name set again: one a person took out under it is no more.
        self.removed.remove(name);
        Ok(())
    }

    fn kept(
        &mut self,
        name: &str,
        secret: &Buffer,
        generated: bool,
        since: Option<Instant>,
    ) -> Result<Generation, Error> {
        crate::usable_name(name)?;
        // A value written anew is one nobody who left could read -- unless
        // it is the value that was there.
        // One a person took out counts as held: its value, which holds still
        // where it is used, is what was there.
        let held = self.entries.get(name).or_else(|| self.removed.get(name));
        let before = held.and_then(|entry| {
            self.unsealed(name, entry, entry.generations.active().generation)
                .ok()
        });
        let anew = before.as_ref().is_none_or(|before| {
            !atomos_cryptography::secret::equal(before.expose_secret(), secret.expose_secret())
        });
        let generations = match held {
            Some(entry) => entry
                .generations
                .replaced(since)
                .map_err(|refusal| rotation(name, refusal))?,
            None => Generations::first(since),
        };
        let generation = generations.active().generation;
        let sealed = self.sealed(name, generation, secret)?;
        self.removed.remove(name);
        self.entries.insert(
            name.to_owned(),
            Entry {
                generations,
                sealed: BTreeMap::from([(generation, sealed)]),
                generated,
            },
        );
        if anew && before.is_none() {
            // Taken out before, its generations begin again: no line of it
            // names a value the vault still keeps.
            self.open.closed(
                |open| matches!(&open.subject, Subject::Entry { name: of, .. } if of == name),
            );
        } else if anew {
            self.entry_closed(name);
        }
        Ok(generation)
    }

    /// Every open line of the entry `name` whose values the vault keeps
    /// none of any more taken away: an entry it holds no more, or whose
    /// every generation is later than the one a line names.
    fn entry_closed(&mut self, name: &str) {
        let kept: Vec<Generation> = self.entries.get(name).map_or_else(Vec::new, |entry| {
            entry
                .generations
                .kept()
                .iter()
                .map(|kept| kept.generation)
                .collect()
        });
        self.open.closed(|open| match &open.subject {
            Subject::Entry { name: of, through } => {
                of == name && kept.iter().all(|generation| generation > through)
            }
            _ => false,
        });
    }

    /// `secret` sealed as the value of `generation` of the entry `name`.
    fn sealed(
        &self,
        name: &str,
        generation: Generation,
        secret: &Buffer,
    ) -> Result<Vec<u8>, Error> {
        Ok(seal::seal(
            &self.key,
            secret.expose_secret(),
            line_name(name, generation).as_bytes(),
        )?)
    }

    /// Phase 1 of a rotation of the entry `name`, which atomos made: its
    /// next generation, `secret`, staged at `since` beside the active one.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`]; [`Error::Rotation`] for an entry a person put
    /// in, or one whose generations refuse the step; [`Error::Unusable`] if
    /// the machine cannot produce a nonce.
    pub fn stage(
        &mut self,
        name: &str,
        secret: &Buffer,
        since: Instant,
    ) -> Result<Generation, Error> {
        let entry = self.entry(name)?;
        if !entry.generated {
            return Err(rotation(name, Refusal::Unmade));
        }
        let generations = entry
            .generations
            .staging(since)
            .map_err(|refusal| rotation(name, refusal))?;
        let generation = generations.last();
        let sealed = self.sealed(name, generation, secret)?;
        let entry = self.entry_mut(name)?;
        entry.generations = generations;
        entry.sealed.insert(generation, sealed);
        Ok(generation)
    }

    /// Phase 2 of a rotation of the entry `name`: its staged generation
    /// active at `since`, the active one superseded -- where `delivered`
    /// says phase 1 reached every machine that holds it.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`]; [`Error::Rotation`] where the generations refuse
    /// the step.
    pub fn activate(
        &mut self,
        name: &str,
        delivered: &Delivered,
        since: Instant,
    ) -> Result<Generation, Error> {
        let entry = self.entry_mut(name)?;
        entry.generations = entry
            .generations
            .activated(delivered, since)
            .map_err(|refusal| rotation(name, refusal))?;
        Ok(entry.generations.active().generation)
    }

    /// Phase 3 of a rotation of the entry `name`: its superseded generation
    /// retired, its value gone from the vault -- where `delivered` says
    /// phase 2 reached every machine that holds it. Answers the generation
    /// retired.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`]; [`Error::Rotation`] where the generations refuse
    /// the step.
    pub fn retire(&mut self, name: &str, delivered: &Delivered) -> Result<Generation, Error> {
        let entry = self.entry_mut(name)?;
        let (after, retired) = entry
            .generations
            .retired(delivered)
            .map_err(|refusal| rotation(name, refusal))?;
        entry.generations = after;
        entry.sealed.remove(&retired);
        self.entry_closed(name);
        Ok(retired)
    }

    /// The entry `name`.
    fn entry(&self, name: &str) -> Result<&Entry, Error> {
        self.entries.get(name).ok_or_else(|| Error::Missing {
            name: name.to_owned(),
        })
    }

    /// The entry `name`, to change.
    fn entry_mut(&mut self, name: &str) -> Result<&mut Entry, Error> {
        self.entries.get_mut(name).ok_or_else(|| Error::Missing {
            name: name.to_owned(),
        })
    }

    /// One secret, by name: the value of its active generation.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when there is no such entry, [`Error::Damaged`]
    /// when it does not open.
    pub fn get(&self, name: &str) -> Result<Buffer, Error> {
        let generation = self.entry(name)?.generations.active().generation;
        self.get_generation(name, generation)
    }

    /// The value of `generation` of the entry `name`: one a counterpart
    /// accepts beside the active one while a rotation overlaps them
    /// ([`Generations::accepted`]).
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when there is no such entry or it keeps no such
    /// generation, [`Error::Damaged`] when it does not open.
    pub fn get_generation(&self, name: &str, generation: Generation) -> Result<Buffer, Error> {
        self.unsealed(name, self.entry(name)?, generation)
    }

    /// The value of `generation` of `entry`, the entry `name`, held or
    /// taken out.
    fn unsealed(&self, name: &str, entry: &Entry, generation: Generation) -> Result<Buffer, Error> {
        let line = line_name(name, generation);
        let sealed = entry
            .sealed
            .get(&generation)
            .ok_or_else(|| Error::Missing { name: line.clone() })?;
        seal::unseal(&self.key, sealed, line.as_bytes()).map_err(|seal::Shut| Error::Damaged {
            what: format!("the entry {line:?} does not open with this vault's key"),
        })
    }

    /// Take an entry out. Answers whether there was one. One atomos made
    /// goes, and what a departure left open of it with it. One a person put
    /// in goes out of sight -- no name, no value read -- but stays sealed,
    /// with what is open of it, until its name is set again or it is
    /// forgotten ([`Self::forget`]): the secret holds still where it is
    /// used, so the next departure lists it, and its old value written
    /// again closes nothing.
    pub fn remove(&mut self, name: &str) -> bool {
        let Some(removed) = self.entries.remove(name) else {
            return false;
        };
        if removed.generated {
            self.entry_closed(name);
        } else {
            self.removed.insert(name.to_owned(), removed);
        }
        true
    }

    /// The entry `name` a person took out ([`Self::remove`]) gone for
    /// good, as the administrator `by` says with their key `key` at `at`
    /// that it is used nowhere any more: its sealed values destroyed, and
    /// each line departures left open of it closed by their act, signed
    /// and kept in the record ([`crate::departure::Closing`]) -- a secret
    /// nothing reads leaves nothing to change. Answers how many lines it
    /// closed, or `None` where the vault keeps no such entry taken out.
    ///
    /// # Errors
    ///
    /// A name that cannot end a closed line, or a key that cannot sign:
    /// nothing is changed.
    pub fn forget(
        &mut self,
        name: &str,
        (key, by, at): (&crate::administrator::PrivateKey, &str, Instant),
    ) -> Result<Option<usize>, Error> {
        if !self.removed.contains_key(name) {
            return Ok(None);
        }
        let closed = self.open.closed_by(
            |open| matches!(&open.subject, Subject::Entry { name: of, .. } if of == name),
            |open| departure::Closing::made(open, at, (key, by)),
        )?;
        self.removed.remove(name);
        Ok(Some(closed))
    }

    /// Give the entry `from` the name `to`, its value as it is: what was
    /// open of it stays open under its new name.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] where it holds no `from`, and as [`Self::put`].
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), Error> {
        let secret = self.get(from)?;
        if from == to {
            return Ok(());
        }
        self.put(to, &secret)?;
        self.open.renamed(from, to);
        self.entries.remove(from);
        Ok(())
    }

    /// What departures left open ([`crate::departure`]).
    #[must_use]
    pub const fn open_things(&self) -> &Record {
        &self.open
    }

    /// `open` kept among what departures left open.
    pub fn left_open(&mut self, open: Open) {
        self.open.opened(open);
    }

    /// The open thing `done` closed, once what the machines say proves it
    /// done: a machine running a version built since the departure, a
    /// device taken out. That line alone: another departure's line of the
    /// same subject, which the proof may not cover, stays. Answers whether
    /// it was there.
    pub fn close(&mut self, done: &Open) -> bool {
        self.open.closed(|open| open == done) == 1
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
            // Taken away, it closes nothing a departure left open of it: the
            // machine runs on the passphrase read, and its pools keep their
            // encryption root, until a new root is proven (roadmap M19.40).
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
            removed: BTreeMap::new(),
            open: Record::default(),
            compartments: BTreeMap::new(),
        };
        for name in self.entries.keys() {
            vault.put_from(self, name)?;
        }
        // One a person took out is sealed anew as well: its value holds
        // still where it is used.
        for (name, entry) in &self.removed {
            let mut sealed = BTreeMap::new();
            for generation in entry.sealed.keys() {
                let value = self.unsealed(name, entry, *generation)?;
                sealed.insert(*generation, vault.sealed(name, *generation, &value)?);
            }
            vault.removed.insert(
                name.clone(),
                Entry {
                    sealed,
                    ..entry.clone()
                },
            );
        }
        for compartment in self.compartments.keys() {
            vault.keep(compartment, &self.compartment(compartment)?)?;
        }
        // The same values, and so the same things open: a new key closes
        // nothing a copy of the old one opens.
        vault.open = self.open.clone();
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
        let every = (self.entries.iter().map(|each| (each, None)))
            .chain(self.removed.iter().map(|each| (each, Some(REMOVED))));
        for ((name, entry), removed) in every {
            for kept in entry.generations.kept() {
                let sealed = entry
                    .sealed
                    .get(&kept.generation)
                    .ok_or_else(|| Error::Damaged {
                        what: format!("generation {} of {name:?} holds no value", kept.generation),
                    })?;
                out.push_str(&line_name(name, kept.generation));
                out.push(format::SEPARATOR);
                out.push_str(&atomos_cryptography::base64::encode_unpadded(sealed));
                if let Some(marks) = marks(kept, entry.generated).or(removed.map(str::to_owned)) {
                    out.push(format::SEPARATOR);
                    out.push_str(&marks);
                }
                out.push('\n');
            }
        }
        out.push_str(&self.open.lines());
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

/// `refusal` of a step of the entry `name`'s generations.
fn rotation(name: &str, refusal: Refusal) -> Error {
    Error::Rotation {
        name: name.to_owned(),
        refusal: Box::new(refusal),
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
mod tests;
