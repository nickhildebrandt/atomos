// SPDX-License-Identifier: Apache-2.0

//! The project's vault, encrypted per administrator (decision 0057, Q-350,
//! Q-393): every secret of the project, opened by any administrator's own
//! key, with no passphrase shared among them.
//!
//! The entries are sealed with the vault's key as a machine's vault seals
//! them (AES-256-GCM-SIV, each bound to its name), and the file ends with
//! its tag under a key derived from it, as a machine's vault does (decision
//! 0019, D-20270101-1108-6). What is new is how the key is kept: not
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
//! compartment machines/gw01 Zp2…         <- a compartment, its body sealed
//! tag 8kQw…                               <- every line above, tagged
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
use atomos_secret::{Buffer, SecretBox};

use crate::administrator::recipient::{self, KEY, Stanza};
use crate::administrator::{PrivateKey, PublicKey};
use crate::compartment::{Body, BodyName, Compartment};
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

/// One line of an entry, as it is read: before its entry is whole.
struct Line {
    /// Its generation, its state and since when.
    kept: Kept,
    /// Its value, sealed.
    sealed: Vec<u8>,
    /// Whether it says atomos made it.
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
    /// The tag over the whole file, and what it was made over.
    tag: format::Tag,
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

    /// The generations of the entry `name`, read in the clear as its
    /// name is: none for an entry it does not hold.
    #[must_use]
    pub fn generations(&self, name: &str) -> Option<Generations> {
        self.entries.get(name).map(|entry| entry.generations)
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
    let mut compartments = BTreeMap::new();
    let mut tag = None;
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
        if tag.is_some() {
            return Err(damaged(
                "there is something after the tag, which is the last line".to_owned(),
            ));
        }
        if line.starts_with(format::FORMER_SEAL) {
            return Err(format::former_seal(&written[at..]));
        }
        if let Some(written_tag) = line.strip_prefix(format::TAG) {
            tag = Some(format::tag_read(written_tag, &written[..at])?);
            continue;
        }
        if compartment_read(line, &mut compartments)? {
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
    let mut entries = BTreeMap::new();
    for (name, read) in lines {
        entries.insert(name.clone(), entry_of(&name, read)?);
    }
    if first {
        return Err(damaged(format!("the first line is not {MAGIC:?}")));
    }
    let tag = tag.ok_or_else(|| {
        damaged(
            "a vault ends with its tag, and this one does not: it was cut short, or the tag was \
             taken away"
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
        tag,
    })
}

/// Whether `line` is a compartment's, read into `compartments` where it is.
/// Any other line after a compartment's is refused: the compartments come
/// last, before the tag.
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
            "a line comes after a compartment, and the compartments come last, before the tag"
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
             `superseded@<instant>` -- and a person's says nothing"
        ))
    };
    let mut words = marked
        .map(|marked| marked.split(' '))
        .into_iter()
        .flatten()
        .peekable();
    let generated = words.next_if_eq(&GENERATED).is_some();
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
        },
    ))
}

/// The number `text` writes in decimal, as a line writes it: digits alone,
/// no `0` before another.
fn decimal(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

/// The entry `name`'s lines, whole: its generations one of the shapes they
/// take, and every line atomos's or none.
fn entry_of(name: &str, lines: Vec<Line>) -> Result<Entry, Error> {
    let generated = lines.iter().any(|line| line.generated);
    if lines.iter().any(|line| line.generated != generated) {
        return Err(Error::Damaged {
            what: format!(
                "the entry {name:?} says on some of its lines, not all, that atomos made it"
            ),
        });
    }
    let kept: Vec<Kept> = lines.iter().map(|line| line.kept).collect();
    let generations = Generations::read(&kept).map_err(|unshaped| Error::Damaged {
        what: format!("the entry {name:?}: {}", atomos_error::said(&unshaped)),
    })?;
    Ok(Entry {
        generations,
        sealed: lines
            .into_iter()
            .map(|line| (line.kept.generation, line.sealed))
            .collect(),
        generated,
    })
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
    /// The key its entries are sealed with, which its tag's key is derived
    /// from.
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
    /// one its tag was made over.
    ///
    /// # Errors
    ///
    /// [`Error::Recipient`] where it is not encrypted to `key`;
    /// [`Error::Damaged`] where the line that is does not open, or the file
    /// is no vault; [`Error::Altered`] where a line was changed.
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
        if !format::TagKey::of(KeyKind::ProjectVaultTag, &opened)?.holds(&file.tag)? {
            return Err(Error::Altered);
        }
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
        let generations = match self.entries.get(name) {
            Some(entry) => entry
                .generations
                .replaced(since)
                .map_err(|refusal| rotation(name, refusal))?,
            None => Generations::first(since),
        };
        let generation = generations.active().generation;
        let sealed = self.sealed(name, generation, secret)?;
        self.entries.insert(
            name.to_owned(),
            Entry {
                generations,
                sealed: BTreeMap::from([(generation, sealed)]),
                generated,
            },
        );
        Ok(generation)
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
        let line = line_name(name, generation);
        let sealed = self
            .entry(name)?
            .sealed
            .get(&generation)
            .ok_or_else(|| Error::Missing { name: line.clone() })?;
        seal::unseal(&self.key, sealed, line.as_bytes()).map_err(|seal::Shut| Error::Damaged {
            what: format!("the entry {line:?} does not open with this vault's key"),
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
        for name in self.entries.keys() {
            vault.put_from(self, name)?;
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
    /// tag over every line.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the tag could not be made.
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
                if let Some(marks) = marks(kept, entry.generated) {
                    out.push(format::SEPARATOR);
                    out.push_str(&marks);
                }
                out.push('\n');
            }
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
        format::TagKey::of(KeyKind::ProjectVaultTag, &self.key)?.tagged(out)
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
#[expect(
    clippy::disallowed_methods,
    reason = "the format's own tests seal a vault to read it back, and write no file"
)]
mod tests {
    use atomos_secret::{Buffer, SecretBox};
    use proptest::prelude::{any, prop_assert, prop_assert_eq};

    use super::{Anchor, MAGIC, Vault, read, said, seal};
    use crate::Error;
    use crate::administrator::{PrivateKey, RecoveryKey};
    use crate::deposit::tests::{DATA, deposited, key};
    use crate::deposit::{self, BackupKeys, DEPOSITED, ENTRY, Refused};

    fn secret(text: &str) -> Buffer {
        Buffer::from(text.as_bytes())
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
                opened.get("pppoe-isp").expect("held").expose_secret(),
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

    /// Verifies: REQ-VAULT-15. Technique: example over a vault of two
    /// recipients and two entries, with an anchor and without, a line that is
    /// neither put before each entry and before the seal in turn. Oracle: the
    /// file itself -- the line the refusal names is the line of the file,
    /// counted from one, that the broken one stands on.
    #[test]
    fn a_line_that_is_neither_a_recipient_nor_an_entry_is_named_by_its_number() {
        let admins = keys(2);
        // Without an anchor, and with one: a line more before the entries.
        for anchored in [false, true] {
            let mut vault = Vault::create(&public(&admins)).expect("made");
            if anchored {
                vault.anchored(&Anchor::default()).expect("anchored");
            }
            vault.put("pppoe-isp", &secret("isp")).expect("put");
            vault.put("tsig", &secret("zone")).expect("put");
            let written = vault.written().expect("written");
            let lines: Vec<&str> = written.lines().collect();
            let first_entry = lines
                .iter()
                .position(|line| line.starts_with("pppoe-isp\t"))
                .expect("an entry");
            // Up to the seal, the last line, which nothing may follow.
            for at in first_entry..lines.len() {
                let mut broken = lines.clone();
                broken.insert(at, "neither");
                let Err(error) = super::read(&(broken.join("\n") + "\n")) else {
                    panic!("{anchored} {at}: a damaged vault read");
                };
                let said = error.to_string();
                assert!(
                    said.contains(&format!("line {} is neither", at + 1)),
                    "{anchored} {at}: {said}"
                );
            }
        }
    }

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
        // Each entry is held under its name, and none under another.
        assert!(
            !Vault::open(&after, &admins[1])
                .expect("theirs now")
                .holds("wlan_office")
        );
        assert_eq!(
            Vault::open(&after, &admins[0])
                .expect("still")
                .recipients()
                .count(),
            2
        );
    }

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
            Err(Error::Altered)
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
        opened
            .entries
            .get_mut("tsig")
            .expect("held")
            .sealed
            .insert(crate::generation::Generation::FIRST, vec![0; 40]);
        assert!(matches!(opened.get("tsig"), Err(Error::Damaged { .. })));
        assert!(matches!(opened.get("nothing"), Err(Error::Missing { .. })));
        assert!(opened.remove("isp"));
        assert!(!opened.remove("isp"));
    }

    /// A recipient's line and a tag, of a vault written for one key: what
    /// a damaged vault's text is made of.
    fn recipient_and_tag() -> (String, String) {
        let admins = keys(1);
        let vault = Vault::create(&public(&admins)).expect("made");
        let good = vault.written().expect("written");
        let recipient = good.lines().nth(1).expect("a recipient").to_owned();
        let tag = good.lines().last().expect("the tag").to_owned();
        (recipient, tag)
    }

    /// `text` refused as damaged, saying `said`.
    fn damaged_saying(text: &str, said: &str) {
        let refused = read(text).expect_err(said);
        assert!(
            matches!(&refused, Error::Damaged { what } if what.contains(said)),
            "{said}: {}",
            atomos_error::said(&refused)
        );
    }

    // Technique: partition of an entry's line by its name and its marks;
    // oracle: the format's grammar -- `name` or `name#g` (g from 2, no
    // leading zero), `generated` before a state, a state's instant, one
    // generation of each number, and the generations of one entry in one
    // of the three shapes, all `generated` or none.
    #[test]
    fn what_is_no_generation_s_line_says_what_about_it_is_not() {
        let (recipient, tag) = recipient_and_tag();
        for (text, said) in [
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\tmade\n{tag}\n"),
                "says after its value \"made\", where",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated made@1\n{tag}\n"),
                "says after its value \"made\"",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated active@01\n{tag}\n"),
                "the instant \"01\"",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated active@1 x\n{tag}\n"),
                "\"x\" more",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated active\n{tag}\n"),
                "\"active\" with no instant",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated retired@1\n{tag}\n"),
                "\"retired\"",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\tactive@1\n{tag}\n"),
                "says after its value \"active@1\"",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\t\n{tag}\n"),
                "says after its value \"\"",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp#1\tAAAA\n{tag}\n"),
                "names no later generation",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp#02\tAAAA\n{tag}\n"),
                "names no later generation",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp#x\tAAAA\n{tag}\n"),
                "names no later generation",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\nisp#2\tAAAA\n{tag}\n"),
                "its generations 1 active, 2 active",
            ),
            (
                format!(
                    "{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated superseded@1\nisp#2\tAAAA\n{tag}\n"
                ),
                "on some of its lines, not all",
            ),
        ] {
            damaged_saying(&text, said);
        }
    }

    #[test]
    fn what_is_no_project_vault_says_what_about_it_is_not() {
        let (recipient, tag) = recipient_and_tag();
        for (text, said) in [
            (String::new(), "first line"),
            ("atomos vault?\n".to_owned(), "first line"),
            (format!("{MAGIC}\n{tag}\nmore\n"), "after the tag"),
            (format!("{MAGIC}\ntag !!\n"), "tag is not base64"),
            (
                format!("{MAGIC}\n{recipient}\ntag AAAA\n"),
                "the tag is 3 bytes long, where a tag is 32",
            ),
            (
                format!("{MAGIC}\nisp\tAAAA\n{recipient}\n{tag}\n"),
                "after an entry",
            ),
            (
                format!("{MAGIC}\nrecipient SHA256:x y\n{tag}\n"),
                "fingerprint, the share",
            ),
            (
                format!("{MAGIC}\nrecipient MD5:x y z\n{tag}\n"),
                "not a key's fingerprint",
            ),
            (
                format!("{MAGIC}\nrecipient SHA256:x !! z\n{tag}\n"),
                "not base64",
            ),
            (
                format!("{MAGIC}\n{recipient}\n{recipient}\n{tag}\n"),
                "twice",
            ),
            (
                format!("{MAGIC}\n{recipient}\nno tab here\n{tag}\n"),
                "neither a recipient",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\t!!\n{tag}\n"),
                "is not base64",
            ),
            (
                format!("{MAGIC}\n{recipient}\nisp\tAAAA\nisp\tAAAA\n{tag}\n"),
                "in it twice",
            ),
            (format!("{MAGIC}\n{recipient}\n"), "ends with its tag"),
            (format!("{MAGIC}\n{tag}\n"), "encrypted to nobody"),
        ] {
            damaged_saying(&text, said);
        }
        assert!(matches!(
            read(&format!("{MAGIC}\n{recipient}\nNOT A NAME\tAAAA\n{tag}\n")),
            Err(Error::Name { .. })
        ));
        assert!(matches!(Vault::create(&[]), Err(Error::Unusable { .. })));
        // A project's vault that ends with a seal, as an atomos before
        // ended one, is said for what it is (decision 0082), never damage.
        assert!(matches!(
            read(&format!("{MAGIC}\n{recipient}\nsealed AAAA\n")),
            Err(Error::Untagged)
        ));
        // One anywhere but last is no vault of before: damage.
        assert!(matches!(
            read(&format!("{MAGIC}\n{recipient}\nsealed AAAA\n{tag}\n")),
            Err(Error::Damaged { .. })
        ));
    }

    // Technique: state transition through the vault's own steps; oracle:
    // cluster-secrets §4.5 -- a rotation is staged, made active and
    // retired, the counterpart reading every generation it accepts and the
    // workload the active one, and the file says each step as it reads
    // it back.
    #[test]
    fn a_made_entry_rotates_by_overlapping_generations_through_the_file() {
        use crate::generation::{Built, Delivered, Generation, State};
        let admins = keys(1);
        let mut vault = Vault::create(&public(&admins)).expect("made");
        let first = vault
            .put_made("shop-key", &secret("one"), 100)
            .expect("made");
        assert_eq!(first, Generation::FIRST);
        let reopen = |vault: &Vault| {
            let written = vault.written().expect("written");
            (Vault::open(&written, &admins[0]).expect("opens"), written)
        };
        let (opened, written) = reopen(&vault);
        assert!(written.contains("\nshop-key\t"), "{written}");
        assert!(written.contains("\tgenerated active@100\n"), "{written}");
        assert_eq!(
            opened.get("shop-key").expect("active").expose_secret(),
            b"one"
        );
        let second = vault
            .stage("shop-key", &secret("two"), 200)
            .expect("phase 1");
        assert_eq!(second.number(), 2);
        let (opened, written) = reopen(&vault);
        assert!(written.contains("\nshop-key#2\t"), "{written}");
        assert!(written.contains("\tgenerated staged@200\n"), "{written}");
        assert_eq!(
            opened.get("shop-key").expect("active").expose_secret(),
            b"one"
        );
        assert_eq!(
            opened
                .get_generation("shop-key", second)
                .expect("staged")
                .expose_secret(),
            b"two"
        );
        assert_eq!(
            read(&written)
                .expect("read")
                .generations("shop-key")
                .map(|kept| kept.accepted()),
            Some(vec![Generation::FIRST, second])
        );
        // Every holder runs an image built before the staging: phase 1 is
        // not delivered; once each runs one built since, it is.
        let held = |vault: &Vault, name: &str| {
            let sealed = read(&vault.written().expect("written")).expect("read");
            Delivered::of([sealed.generations(name).as_ref().map(Built::of)])
        };
        let before = Delivered::of([Some(Built {
            active: Generation::FIRST,
            kept: vec![Generation::FIRST],
        })]);
        assert!(matches!(
            vault.activate("shop-key", &before, 300),
            Err(Error::Rotation { .. })
        ));
        let staged = held(&vault, "shop-key");
        vault.activate("shop-key", &staged, 300).expect("phase 2");
        let (opened, written) = reopen(&vault);
        assert!(
            written.contains("\tgenerated superseded@300\n"),
            "{written}"
        );
        assert_eq!(
            opened.get("shop-key").expect("active").expose_secret(),
            b"two"
        );
        assert!(matches!(
            vault.retire("shop-key", &staged),
            Err(Error::Rotation { .. })
        ));
        let active = held(&vault, "shop-key");
        assert_eq!(
            vault.retire("shop-key", &active).expect("phase 3"),
            Generation::FIRST
        );
        let (opened, written) = reopen(&vault);
        assert!(!written.contains("\nshop-key\t"), "{written}");
        assert_eq!(
            opened.get("shop-key").expect("active").expose_secret(),
            b"two"
        );
        assert!(matches!(
            opened.get_generation("shop-key", Generation::FIRST),
            Err(Error::Missing { .. })
        ));
        assert_eq!(
            opened.generations("shop-key").map(|kept| kept.kept()),
            Some(vec![crate::generation::Kept {
                generation: second,
                state: State::Active,
                since: Some(300),
            }])
        );
    }

    // Technique: partition; oracle: "never by a person" -- only a value
    // atomos made changes by overlapping generations, and a value is not
    // replaced in place while a rotation overlaps two.
    #[test]
    fn a_person_s_value_never_rotates_and_a_rotation_is_never_replaced() {
        let admins = keys(1);
        let mut vault = Vault::create(&public(&admins)).expect("made");
        vault.put("stripe", &secret("live")).expect("put");
        assert!(matches!(
            vault.stage("stripe", &secret("other"), 1),
            Err(Error::Rotation { refusal, .. })
                if *refusal == crate::generation::Refusal::Unmade
        ));
        assert!(matches!(
            vault.stage("absent", &secret("x"), 1),
            Err(Error::Missing { .. })
        ));
        assert!(matches!(
            vault.activate("absent", &crate::generation::Delivered::to_no_holder(), 1),
            Err(Error::Missing { .. })
        ));
        assert!(matches!(
            vault.retire("absent", &crate::generation::Delivered::to_no_holder()),
            Err(Error::Missing { .. })
        ));
        vault.put_made("made", &secret("one"), 1).expect("made");
        vault.stage("made", &secret("two"), 2).expect("phase 1");
        let refused = vault.put("made", &secret("three")).expect_err("under way");
        assert!(
            matches!(&refused, Error::Rotation { name, .. } if name == "made"),
            "{refused:?}"
        );
        assert!(atomos_error::said(&refused).contains("under way"));
    }

    // Technique: property-like partition over the line's name; oracle:
    // each value is sealed bound to its generation's line, so a value moved
    // to another generation's line opens no more.
    #[test]
    fn a_value_moved_to_another_generation_opens_no_more() {
        let admins = keys(1);
        let mut vault = Vault::create(&public(&admins)).expect("made");
        vault.put_made("made", &secret("one"), 1).expect("made");
        vault.stage("made", &secret("two"), 2).expect("phase 1");
        let mut swapped = vault.entries.get("made").expect("held").clone();
        let first = swapped
            .sealed
            .remove(&crate::generation::Generation::FIRST)
            .expect("one");
        let second = crate::generation::Generation::of(2).expect("two");
        let other = swapped.sealed.insert(second, first).expect("two");
        swapped
            .sealed
            .insert(crate::generation::Generation::FIRST, other);
        vault.entries.insert("made".to_owned(), swapped);
        assert!(
            matches!(vault.get("made"), Err(Error::Damaged { what }) if what.contains("\"made\""))
        );
        assert!(matches!(
            vault.get_generation("made", second),
            Err(Error::Damaged { what }) if what.contains("made#2")
        ));
        // A generation kept with no value is written by nobody: refused
        // rather than written as a line no reader takes.
        vault
            .entries
            .get_mut("made")
            .expect("held")
            .sealed
            .remove(&second);
        assert!(matches!(
            vault.written(),
            Err(Error::Damaged { what }) if what == "generation 2 of \"made\" holds no value"
        ));
    }

    // Technique: metamorphic; oracle: a vault sealed again for fewer
    // administrators keeps every generation, its state and its value.
    #[test]
    fn a_rotation_under_way_survives_the_vault_sealed_again() {
        let admins = keys(2);
        let mut vault = Vault::create(&public(&admins)).expect("made");
        vault.put_made("made", &secret("one"), 1).expect("made");
        vault.stage("made", &secret("two"), 2).expect("phase 1");
        let rekeyed = vault.rekeyed(&public(&admins[..1])).expect("rekeyed");
        let written = rekeyed.written().expect("written");
        let opened = Vault::open(&written, &admins[0]).expect("opens");
        assert_eq!(opened.generations("made"), vault.generations("made"));
        let second = crate::generation::Generation::of(2).expect("two");
        assert_eq!(
            opened
                .get_generation("made", second)
                .expect("staged")
                .expose_secret(),
            b"two"
        );
        assert_eq!(read(&written).expect("read").generations("absent"), None);
    }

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
        assert!(format!("{opened:?}").contains("Machine(\"gw01\")"));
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
        let tag = format!(
            "tag {}",
            atomos_cryptography::base64::encode_unpadded(&[0; atomos_cryptography::mac::LENGTH])
        );
        let line = "compartment machines/gw AAAA";
        for (text, said) in [
            (
                format!("{MAGIC}\n{recipient}\ncompartment machines/gw\n{tag}\n"),
                "not a name and a sealed body",
            ),
            (
                format!("{MAGIC}\n{recipient}\ncompartment keys AAAA\n{tag}\n"),
                "no compartment's name",
            ),
            (
                format!("{MAGIC}\n{recipient}\ncompartment machines/gw !!\n{tag}\n"),
                "the compartment machines/gw's body is not base64",
            ),
            (
                format!("{MAGIC}\n{recipient}\n{line}\n{line}\n{tag}\n"),
                "the compartment machines/gw is in it twice",
            ),
            (
                format!("{MAGIC}\n{recipient}\ncompartment machines/gw AAAA\nisp\tAAAA\n{tag}\n"),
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
                "tag [A-Za-z0-9+/]{0,48}",
                "sealed [A-Za-z0-9+/]{0,40}",
                "[a-z0-9_-]{0,12}\t[A-Za-z0-9+/]{0,40}(\tgenerated)?",
                "[a-z0-9_-]{1,12}(#[0-9]{1,3})?\t[A-Za-z0-9+/]{0,40}\t(generated )?(staged|active|superseded|retired)@[0-9]{1,4}",
                ".{0,40}",
            ]
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn any_text_is_a_project_vault_or_refused(
                lines in prop::collection::vec(line(), 0..8)
            ) {
                let _ = read(&lines.join("\n"));
            }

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
        // Its line changed is a vault altered.
        let changed = written.replacen("anchor ", "anchor A", 1);
        assert!(matches!(
            Vault::open(&changed, &held[0]),
            Err(Error::Altered | Error::Damaged { .. })
        ));
        assert_eq!(anchor.differences(&anchor), Vec::<String>::new());
    }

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
            let text = format!(
                "{}\ntag {}\n",
                shuffled.join("\n"),
                atomos_cryptography::base64::encode_unpadded(
                    &[0; atomos_cryptography::mac::LENGTH]
                )
            );
            let error = read(&text).expect_err("refused");
            assert!(
                error.to_string().contains(said),
                "{said}: {}",
                atomos_error::said(&error)
            );
        }
    }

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

    /// Technique: partition, by where a name is and how it is sealed.
    /// Oracle: the lines of the two vaults, read by hand -- decision 0012's
    /// names in the clear, and every value sealed anew under a new key.
    #[test]
    fn two_vaults_held_apart_say_each_name_by_where_it_is() {
        let held = keys(2);
        let mut before = Vault::create(&public(&held[..1])).expect("made");
        for (name, value) in [("kept", "same"), ("changed", "first"), ("gone", "x")] {
            before.put(name, &secret(value)).expect("put");
        }
        before
            .put_made("rotated", &secret("one"), 60)
            .expect("made");
        let gw = crate::compartment::Compartment::machine("gw").expect("a machine's");
        let fw = crate::compartment::Compartment::machine("fw").expect("a machine's");
        let mut body = crate::compartment::Body::default();
        body.put("passphrase", b"p").expect("put");
        before.keep(&gw, &body).expect("kept");
        let first = read(&before.written().expect("written")).expect("read");
        let mut after = Vault::open(&before.written().expect("written"), &held[0]).expect("opens");
        after.put("changed", &secret("second")).expect("put");
        after.remove("gone");
        after
            .put_generated("ca_root", &secret("root"))
            .expect("made");
        after.keep(&fw, &body).expect("kept");
        // A generation staged beside the active one, whose value is sealed
        // as it was: the entry is held otherwise.
        after.stage("rotated", &secret("two"), 120).expect("staged");
        let second = read(&after.written().expect("written")).expect("read");
        let apart = first.apart(&second);
        assert_eq!(apart.only_here, ["gone"]);
        assert_eq!(apart.only_there, ["ca_root", "machines/fw"]);
        assert_eq!(apart.otherwise, ["changed", "rotated"]);
        // The other way round, each side its mirror.
        let mirrored = second.apart(&first);
        assert_eq!(
            (mirrored.only_here, mirrored.only_there, mirrored.otherwise),
            (apart.only_there, apart.only_here, apart.otherwise)
        );
        // Itself: nothing apart.
        assert_eq!(first.apart(&first), super::Apart::default());
        // A name made by atomos in one and put in by a person in the other
        // is held otherwise, its sealed value the same bytes.
        let written = before.written().expect("written");
        let line = written
            .lines()
            .find(|line| line.starts_with("kept\t"))
            .expect("its line");
        let marked =
            read(&written.replace(line, &format!("{line}\tgenerated"))).expect("read, unopened");
        assert_eq!(first.apart(&marked).otherwise, ["kept"]);
        // Sealed under another key, every name both hold is held otherwise.
        let rekeyed = Vault::open(&before.written().expect("written"), &held[0])
            .expect("opens")
            .rekeyed(&public(&held[1..]))
            .expect("rekeyed");
        let rekeyed = read(&rekeyed.written().expect("written")).expect("read");
        assert_eq!(
            first.apart(&rekeyed).otherwise,
            ["changed", "gone", "kept", "machines/gw", "rotated"]
        );
    }

    /// Verifies: REQ-VAULT-359. Technique: partition, by an entry's maker --
    /// a person, a value drawn, one made for a workload with its next
    /// generation staged -- each put from one vault into another sealed
    /// under another key. Oracle: the first vault's own answers for the
    /// entry, generation by generation, and the second written and opened
    /// again.
    #[test]
    fn an_entry_put_from_another_vault_keeps_its_generations_and_its_maker() {
        let held = keys(2);
        let mut from = Vault::create(&public(&held[..1])).expect("made");
        from.put("typed", &secret("a person's")).expect("put");
        from.put_generated("drawn", &secret("drawn")).expect("put");
        from.put_made("made", &secret("one"), 60).expect("made");
        from.stage("made", &secret("two"), 120).expect("staged");
        let mut into = Vault::create(&public(&held[1..])).expect("made");
        into.put("made", &secret("put in by hand")).expect("put");
        for name in ["typed", "drawn", "made"] {
            into.put_from(&from, name).expect("put from");
        }
        let opened = Vault::open(&into.written().expect("written"), &held[1]).expect("opens");
        for name in ["typed", "drawn", "made"] {
            assert_eq!(opened.generations(name), from.generations(name), "{name}");
            assert_eq!(opened.is_generated(name), from.is_generated(name), "{name}");
            let kept = from.generations(name).expect("held").kept();
            for generation in kept.iter().map(|kept| kept.generation) {
                assert_eq!(
                    opened
                        .get_generation(name, generation)
                        .expect("opens")
                        .expose_secret(),
                    from.get_generation(name, generation)
                        .expect("opens")
                        .expose_secret(),
                    "{name} {generation:?}"
                );
            }
        }
        assert_eq!(
            from.generations("made").expect("held").kept().len(),
            2,
            "the active generation and the staged one"
        );
        assert!(matches!(
            into.put_from(&from, "none"),
            Err(Error::Missing { .. })
        ));
    }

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

    #[expect(
        clippy::disallowed_types,
        reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
    )]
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
                KeyKind::ClusterAuthority,
                KeyKind::ClusterServiceAccount,
                KeyKind::ClusterToken,
                KeyKind::SshHostAuthority,
                KeyKind::BackupKey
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
                .put(&name, &Buffer::from(bytes.as_slice()))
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

    /// `recipients`' vault holding `backup`'s entry, as the deposit's tests
    /// make it, sealed as it is written down, to be opened again by each
    /// recipient's key: the deposit's tests that open a deposit through the
    /// vault stand here, where the vault is written.
    fn deposits_vault(recipients: &[PrivateKey], backup: &BackupKeys) -> String {
        deposit::tests::vault(recipients, backup)
            .written()
            .expect("written")
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BACKUP-19. Technique: property. Oracle: Q-397 as
        /// amended by decision 0096 -- a key deposited opens, through the
        /// project's vault, with the key of every recipient of the vault (the
        /// administrators holding `full` and the recovery key, a recipient as
        /// an administrator is) to the very key deposited, and with no key
        /// outside it.
        #[test]
        fn a_deposit_opens_through_the_vault_for_every_recipient_and_for_no_key_outside_it(
            byte in any::<u8>(),
            administrators in 1..4usize,
        ) {
            let recipients = keys(administrators + 1);
            let outsider = PrivateKey::generate().expect("a key");
            let backup = BackupKeys::made().expect("made");
            let written = deposits_vault(&recipients, &backup);
            let machine = keys(1);
            let (deposit, signature) = deposited(&key(byte), &backup, &DATA, &machine[0]);
            let signers = public(&machine);
            for recipient in &recipients {
                let opened = Vault::open(&written, recipient).expect("a recipient opens it");
                let key = deposit
                    .opened(&opened, &DATA, &signature, &signers)
                    .expect("it opens");
                prop_assert_eq!(key.expose_secret(), &[byte; DEPOSITED]);
            }
            let refused = matches!(
                Vault::open(&written, &outsider),
                Err(Error::Recipient { .. })
            );
            prop_assert!(refused, "an outsider's key opens nothing");
        }
    }

    /// Verifies: REQ-BACKUP-19. Technique: scenario, and a partition of
    /// the scope. Oracle: Q-397 as amended by decision 0096, and the
    /// personalsecrets addendum: the recovery key is the one the recovery
    /// engine derives from its words -- read from its paper, for the scope
    /// its record names -- and that key opens the vault and every deposit
    /// through it; read for another scope, the words make no key the
    /// project lists.
    #[test]
    fn a_deposit_opens_through_the_vault_with_the_recovery_key_read_from_its_words() {
        let (code, paper) = crate::administrator::recovery::tests::committed();
        let made = RecoveryKey::committed(&code, "office").expect("a key");
        let listed = made.public().expect("public");
        let backup = BackupKeys::made().expect("made");
        let written = deposits_vault(&[keys(1).remove(0), made.key().clone()], &backup);
        let machine = keys(1);
        let (deposit, signature) = deposited(&key(7), &backup, &DATA, &machine[0]);
        let typed = RecoveryKey::read(&paper, "office", &listed).expect("the words read");
        let opened = Vault::open(&written, typed.key.key()).expect("the recovery key opens it");
        let key = deposit
            .opened(&opened, &DATA, &signature, &public(&machine))
            .expect("it opens");
        assert_eq!(key.expose_secret(), &[7; DEPOSITED]);
        assert!(RecoveryKey::read(&paper, "elsewhere", &listed).is_err());
    }

    /// Verifies: REQ-BACKUP-19. Technique: state transition. Oracle:
    /// decision 0057 ("leaving rotates what the leaver could read") and the
    /// bound M10.16 states: after the pair is rotated in the act that removes
    /// a holder of `full`, their copy of the vault from before opens no
    /// deposit written after it and still opens one written before; the
    /// vault after opens both, and the one who stays opens both.
    #[test]
    fn a_holder_removed_opens_deposits_from_before_the_rotation_and_none_from_after() {
        let (staying, leaving) = (keys(1), keys(1));
        let before = BackupKeys::made().expect("made");
        let old = deposits_vault(&[staying[0].clone(), leaving[0].clone()], &before);
        let machine = keys(1);
        let signers = public(&machine);
        let (earlier, earlier_signature) = deposited(&key(1), &before, &DATA, &machine[0]);
        // The removal: the vault sealed anew for those who stay, and the
        // pair rotated in the same act.
        let after = before.rotated().expect("rotated");
        let mut new = Vault::open(&old, &staying[0])
            .expect("opens")
            .rekeyed(&public(&staying))
            .expect("rekeyed");
        new.put_generated(ENTRY, &after.entry().expect("entry"))
            .expect("put");
        let new = new.written().expect("written");
        let (later, later_signature) = deposited(&key(2), &after, &DATA, &machine[0]);
        assert_ne!(earlier.recipient(), later.recipient());
        assert_eq!(
            after.fingerprints().expect("fingerprints"),
            [later.recipient().to_owned(), earlier.recipient().to_owned()]
        );
        // The leaver's copy from before.
        let copy = Vault::open(&old, &leaving[0]).expect("their copy opens");
        assert_eq!(
            earlier
                .opened(&copy, &DATA, &earlier_signature, &signers)
                .expect("from before")
                .expose_secret(),
            &[1; DEPOSITED]
        );
        assert!(matches!(
            later.opened(&copy, &DATA, &later_signature, &signers),
            Err(Refused::Foreign { recipient }) if recipient == later.recipient()
        ));
        assert!(matches!(
            Vault::open(&new, &leaving[0]),
            Err(Error::Recipient { .. })
        ));
        // The vault after, for the one who stays: both.
        let kept = Vault::open(&new, &staying[0]).expect("opens");
        for (deposit, signature, byte) in [
            (&earlier, &earlier_signature, 1),
            (&later, &later_signature, 2),
        ] {
            assert_eq!(
                deposit
                    .opened(&kept, &DATA, signature, &signers)
                    .expect("opens")
                    .expose_secret(),
                &[byte; DEPOSITED]
            );
        }
    }
}
