// SPDX-License-Identifier: Apache-2.0

//! The project's vault as this computer wrote it last (realuse-r21-1, as
//! the coordinator ruled it on 2026-12-31): kept beside the machines'
//! witnesses, in the project's keys directory, so that a project's folder
//! put back -- edits thrown away, yesterday's copy laid back -- never loses
//! what a build wrote into the vault.
//!
//! Every write of the project's vault through its [`Guard`] writes, in the
//! same write of several files (`atomos_yaml_edit::replaced`: all of them
//! or none, a crash between two finished by the next command), the vault's
//! new text as it is sealed, byte for byte, as the newest of the last
//! [`KEPT`] copies, `<keys>/<vault's file>.1` to `.3`, each for its owner
//! alone. A copy opens with nothing the project's vault does not need too:
//! one sealed to a key the vault written now is not sealed to -- an
//! administrator removed, a recovery key replaced -- is not carried on.
//!
//! What such a write takes out of the vault is kept all the same, in the
//! same write, and in the clear alone: the fingerprint of every key the
//! vault was sealed to and is no more, with who held it, the day and by
//! whom (`<keys>/<vault's file>.taken-out`; putbackremoved, realuse-r35-2;
//! acceptnamed). That record never rotates with the copies -- every build
//! writes the vault -- and a key leaves it only where a write here seals
//! the vault to that key again, or `atomos vault accept` gives it the vault
//! back, once the person at the terminal typed its holder's name. It is
//! written whenever a copy is, and ends with a closing line that counts and
//! digests its rows: taken away beside the copies, cut off or changed, it
//! is refused as lost, never read as no key taken out ([`Loss`]); written
//! anew only once its name is typed at a terminal, from the copies kept.
//!
//! A build, a test and a publication hold the project's vault to the newest
//! copy before they write anything ([`held_to_written`]) -- what they find
//! not in step judged again under the vault's lock, so that a write another
//! command makes meanwhile is never taken for a put-back -- and every write
//! through the guard does again under the lock: a vault this computer wrote
//! before the last one, one that lacks an entry or a compartment the last
//! one holds, or one sealed to a key a write here took out of it -- a
//! removal reverted, or the key admitted again on another computer, which
//! this computer cannot tell apart (decision 0057: leaving rotates what the
//! leaver could read) -- is refused in one sentence naming the two commands
//! that settle it -- `atomos vault restore`, which puts the last one back
//! ([`restore`]), and `atomos vault accept`, which keeps the vault as it is,
//! the last one kept as an older copy ([`accept`]) -- and no file to delete
//! by hand. By the names in the clear (decision 0012), asking nobody
//! anything. A computer that never wrote the removal -- a clone made
//! afterwards, another administrator's -- keeps no record of it and finds
//! nothing.
//!
//! A copy is put back only into its own project: held to the project's
//! file by its anchor, as every vault opened is, and to the project's own
//! identity, the seed of its register ([`crate::register::SEED`]), where
//! the copy keeps one (the coordinator's ruling of 2026-12-31 on the
//! block's review). A project that keeps no register yet has no identity
//! of its own but its anchor.
//!
//! The copies are no backup: they lie in the project's folder, beside the
//! witnesses, and go where it goes -- a folder put back whole, its keys
//! directory with it, takes them back with it, and a folder deleted takes
//! them away.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_output::{Output, Summary};
use atomos_vault::administrator::{Day, PrivateKey};
use atomos_vault::compartment::Compartment;
use atomos_vault::project;
use atomos_yaml_edit::Replacement;

use super::{Asking, Guard, PRIVATE};
use crate::command_line::arguments::Rehearsal;

/// How many vaults back this computer keeps: the last one written, and the
/// two before it, by which a vault put back to one of them is known for
/// what it is.
pub(crate) const KEPT: usize = 3;

/// What a copy holds where the vault was accepted as not there (`atomos
/// vault accept` where it was taken away to start anew): nothing, so that a
/// vault made since, or none, is in step with it, and no vault comes back.
const NONE: &str = "";

/// What the file of the keys taken out ([`TakenOut`]) is named after the
/// vault's file name: `atomos.project.vault.taken-out`.
const TAKEN_OUT: &str = "taken-out";

/// The columns of the keys taken out ([`TakenOut`]): each key's
/// fingerprint, as the vault names its recipients; who held it -- an
/// administrator's name, or the recovery key -- as the project's file said
/// when it was taken out, left empty where the file named nobody for it;
/// the day it was taken out, at UTC; and by whom -- the administrator whose
/// key the write was made with, as the project's file named them, left
/// empty where it named nobody for that key.
const TAKEN_OUT_FORM: atomos_tsv::Form<4> =
    atomos_tsv::Form::new(["fingerprint", "holder", "removed", "by"])
        .with_optional(&["holder", "removed", "by"]);

/// What the file of the keys taken out ([`TakenOut`]) begins with: its
/// prose, which a reader of a table passes over.
const TAKEN_OUT_PROSE: &str = "# The keys a write on this computer took out of the project's \
                             vault, which atomos alone writes: a vault sealed to one again is \
                             refused as put back, and this file taken away or cut short is \
                             said, never read as no key.\n";

/// The line the file of the keys taken out began with where an atomos
/// before 2027-01-01 wrote it, without who and when and without its
/// closing line: refused at it, never read (decision 0082).
const OLDER_PROSE: &str = "# The keys a write on this computer took out of the project's vault: \
                           a vault sealed to one again is refused as put back.";

/// What the last line of the keys taken out begins with: the count of its
/// rows and the SHA-256 of their lines follow ([`closing_line`]), so that a
/// file cut off at a line's end, as one cut inside a line, is found.
const CLOSING: &str = "# end: rows ";

/// The last [`KEPT`] vaults this computer wrote of one project, newest
/// first, as their files hold them, and the keys its writes took out of
/// the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Written {
    /// Where each is kept.
    paths: [PathBuf; KEPT],
    /// What each holds; none where it is not there.
    texts: [Option<String>; KEPT],
    /// The keys taken out.
    taken_out: TakenOut,
}

/// The keys a write of the project's vault on this computer took out of
/// it -- an administrator removed or left without `full`, a key renewed,
/// the recovery key replaced -- each by its fingerprint, in the clear, with
/// who held it, the day and by whom: kept in `<keys>/<vault's
/// file>.taken-out` and written in the same write as the vault and its
/// copies, whenever a copy is kept -- as a table without a row where no key
/// was taken out -- so that the copies witness it: not there beside them it
/// is lost, never read as no key ([`Loss::Gone`]). It ends with a closing
/// line that counts its rows and holds the SHA-256 of their lines, so that a
/// file cut off at a line's end is found as one cut inside a line is
/// ([`Loss::Damaged`]). That guards against loss and accident alone: who
/// can write this person's files at will writes a closing line too.
///
/// It never rotates with the copies: a key leaves it only where a write here
/// seals the vault to it again -- an admission of the same key -- or `atomos
/// vault accept` keeps a vault sealed to it, once the person at the terminal
/// typed its holder's name. A vault sealed to one of them is one put back,
/// or one the key was admitted to again on another computer, which this
/// computer cannot tell apart ([`Standing::Readmitted`]). Lost, it is
/// written anew only once the person at the terminal typed its file's name
/// ([`record_word`]), from the copies kept ([`Written::rebuilt`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct TakenOut {
    /// Where it is kept.
    path: PathBuf,
    /// What its file holds; none where it is not there, or holds bytes that
    /// are no UTF-8 text.
    text: Option<String>,
    /// The bytes its file holds where they are no UTF-8 text: a record
    /// damaged ([`Loss::Damaged`]), which the one writer, holding every
    /// file to the text it read, cannot write over -- taken away first
    /// where it is written anew ([`Written::unreadable_taken_away`]).
    unreadable: Option<Vec<u8>>,
}

/// A key taken out, as the record of the keys taken out keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Removal {
    /// Who held it: an administrator's name, [`crate::admin::RECOVERY`], or
    /// empty where the project's file named nobody for it.
    holder: String,
    /// The day it was taken out, at UTC; none where its record was lost
    /// and written anew from a copy kept that is sealed to it
    /// ([`Written::rebuilt`]).
    removed: Option<Day>,
    /// The administrator whose key the write was made with, as the
    /// project's file named them, or the recovery key; empty where it named
    /// nobody for that key.
    by: String,
}

/// What a write that takes keys out of the vault records of each: who held
/// it, by the fingerprint of its key, as the project's file names them
/// before the write; who made the write; and the day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Taking {
    /// Who holds each key the project's file names, by its fingerprint.
    pub(crate) holders: BTreeMap<String, String>,
    /// Who made the write, as the file names the key it was made with;
    /// empty where it names nobody for it.
    pub(crate) by: String,
    /// The day, at UTC.
    pub(crate) on: Day,
}

/// What the record of the keys taken out holds, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Record {
    /// Each key taken out, by its fingerprint: none where no key was, or
    /// where this computer keeps neither a copy of the vault nor the record
    /// -- it never wrote the vault.
    Kept(BTreeMap<String, Removal>),
    /// Not there beside the copies, or not in its form: which keys a write
    /// here took out is not known.
    Lost(Loss),
}

/// Why the record of the keys taken out is lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Loss {
    /// Not there, where the copies it is written with are kept.
    Gone,
    /// In the form an atomos before 2027-01-01 wrote, which is not read
    /// (decision 0082).
    Older,
    /// Not in its form: why, by the line where a line says it.
    Damaged(String),
}

impl TakenOut {
    /// The record kept at `path` as its file holds it: read as bytes, so
    /// that one that holds no UTF-8 text is a record damaged, refused with
    /// its ways out, and no error that stops every command before it is
    /// said.
    ///
    /// # Errors
    ///
    /// A file that is there and cannot be read.
    fn read(path: PathBuf) -> Result<Self, Error> {
        let (text, unreadable) = match std::fs::read(&path) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(text) => (Some(text), None),
                Err(no_text) => (None, Some(no_text.into_bytes())),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (None, None),
            Err(error) => Err(error).with_context(|| format!("reading {}", path.display()))?,
        };
        Ok(Self {
            path,
            text,
            unreadable,
        })
    }

    /// What it holds, where copies of the vault are kept -- `copies` -- or
    /// not: a record not there beside copies is lost.
    fn record(&self, copies: bool) -> Record {
        if self.unreadable.is_some() {
            return Record::Lost(Loss::Damaged(
                "it holds bytes that are no UTF-8 text".to_owned(),
            ));
        }
        match &self.text {
            None if copies => Record::Lost(Loss::Gone),
            None => Record::Kept(BTreeMap::new()),
            Some(text) => record_in(text).map_or_else(Record::Lost, Record::Kept),
        }
    }

    /// The file that holds `keys`, where it changes.
    ///
    /// # Errors
    ///
    /// A fingerprint that is no column of a table.
    fn changed_to(&self, keys: &BTreeMap<String, Removal>) -> Result<Option<Replacement>, Error> {
        let after = Some(record_of(keys)?);
        Ok((after != self.text).then(|| Replacement {
            path: self.path.clone(),
            before: self.text.clone(),
            after,
            mode: PRIVATE,
        }))
    }
}

/// The record of the keys taken out that `text` is: each key by its
/// fingerprint, its rows as many and as the closing line says.
///
/// # Errors
///
/// [`Loss::Older`] where it begins as an atomos before 2027-01-01 wrote it,
/// and [`Loss::Damaged`] where it ends inside a line or without its closing
/// line, has a line that is no row or names no administrator, or rows other
/// than its closing line counts and digests.
fn record_in(text: &str) -> Result<BTreeMap<String, Removal>, Loss> {
    if text.lines().next() == Some(OLDER_PROSE) {
        return Err(Loss::Older);
    }
    let Some(whole) = text.strip_suffix('\n') else {
        return Err(Loss::Damaged(
            "it ends inside a line: it was cut off".to_owned(),
        ));
    };
    let (table, closing) = whole.rsplit_once('\n').unwrap_or(("", whole));
    if !closing.starts_with(CLOSING) {
        return Err(Loss::Damaged(
            "it ends without its closing line: it was cut off at a line's end".to_owned(),
        ));
    }
    let mut keys = BTreeMap::new();
    let mut rows = String::new();
    // Every line but a blank one and the prose's a row, as the table's
    // reader takes them ([`atomos_tsv::Form::rows`]), each kept as written
    // for the digest.
    let lines = table.lines().enumerate().map(|(at, line)| (at + 1, line));
    for (line, written) in
        lines.filter(|(_, line)| !line.trim().is_empty() && !line.starts_with('#'))
    {
        let [fingerprint, holder, removed, by] = TAKEN_OUT_FORM
            .row(written)
            .map_err(|misfit| Loss::Damaged(atomos_tsv::Refused { line, misfit }.to_string()))?;
        for (column, name) in [("holder", holder), ("by", by)] {
            if !is_holder(name) {
                return Err(Loss::Damaged(format!(
                    "line {line} names nobody in the column `{column}`: an administrator's \
                     name, `{}` or nothing",
                    crate::admin::RECOVERY
                )));
            }
        }
        let removed = if removed.is_empty() {
            None
        } else {
            let Ok(day) = removed.parse::<Day>() else {
                return Err(Loss::Damaged(format!(
                    "line {line} has no day in the column `removed`"
                )));
            };
            Some(day)
        };
        rows.push_str(written);
        rows.push('\n');
        keys.insert(
            fingerprint.to_owned(),
            Removal {
                holder: holder.to_owned(),
                removed,
                by: by.to_owned(),
            },
        );
    }
    if closing != closing_line(&rows, keys.len()) {
        return Err(Loss::Damaged(format!(
            "its closing line does not say the {} rows it holds and their SHA-256: a row was \
             taken out, added or changed",
            keys.len()
        )));
    }
    Ok(keys)
}

/// Whether `name` says who held a key, or made a write, as the record keeps
/// it: an administrator's name, the recovery key, or nothing -- never a
/// character a terminal acts on.
fn is_holder(name: &str) -> bool {
    name.is_empty()
        || name == crate::admin::RECOVERY
        || atomos_dns::name::is_name(name, atomos_brake::kept::NAME)
}

/// The record of the keys taken out that holds `keys`: its prose, a row for
/// each, and its closing line.
///
/// # Errors
///
/// A fingerprint that is no column of a table.
fn record_of(keys: &BTreeMap<String, Removal>) -> Result<String, Error> {
    let mut rows = String::new();
    for (fingerprint, removal) in keys {
        rows.push_str(
            &TAKEN_OUT_FORM.write([
                fingerprint,
                &removal.holder,
                &removal
                    .removed
                    .map_or_else(String::new, |day| day.to_string()),
                &removal.by,
            ])?,
        );
        rows.push('\n');
    }
    Ok(format!(
        "{TAKEN_OUT_PROSE}{rows}{}\n",
        closing_line(&rows, keys.len())
    ))
}

/// The closing line of a record of `count` keys taken out whose rows are
/// `rows`, each line ended: [`CLOSING`], the count, and the SHA-256 of the
/// rows' lines, by which a row taken out, added or changed, and a file cut
/// off, are found (no security boundary: who writes the file writes the
/// line too).
fn closing_line(rows: &str, count: usize) -> String {
    format!(
        "{CLOSING}{count}, SHA-256 {}",
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(rows.as_bytes()))
    )
}

/// The key `fingerprint`, held by `holder`, said: `ada (SHA256:...)`, or
/// the fingerprint alone where the project's file named nobody for it.
fn key_said(fingerprint: &str, holder: &str) -> String {
    if holder.is_empty() {
        fingerprint.to_owned()
    } else {
        format!("{holder} ({fingerprint})")
    }
}

/// The recipients of the project's vault `text`, in the clear; none where
/// there is no vault.
///
/// # Errors
///
/// A text that does not read as a project's vault.
fn recipients_of(text: Option<&str>) -> Result<BTreeSet<String>, Error> {
    Ok(text
        .map(project::read)
        .transpose()?
        .iter()
        .flat_map(project::Sealed::recipients)
        .map(str::to_owned)
        .collect())
}

impl Written {
    /// The copies kept of the vault at `vault`, in its project's keys
    /// directory.
    ///
    /// # Errors
    ///
    /// A copy that is there and cannot be read.
    pub(crate) fn read(vault: &Path) -> Result<Self, Error> {
        let keys = crate::material::beside(vault);
        let name = vault.file_name().unwrap_or_default().to_string_lossy();
        let paths = [1, 2, 3].map(|at| keys.join(format!("{name}.{at}")));
        let mut texts = [None, None, None];
        for (text, path) in texts.iter_mut().zip(&paths) {
            *text = read_if_there(path)?;
        }
        let taken_out = TakenOut::read(taken_out_at(vault))?;
        Ok(Self {
            paths,
            texts,
            taken_out,
        })
    }

    /// The keys a write here took out of the vault, as their record holds
    /// them: lost where it is not there beside a copy, the copies and it
    /// being written together, or not in its form.
    fn record(&self) -> Record {
        self.taken_out
            .record(self.texts.iter().any(Option::is_some))
    }

    /// Whether the record of the keys taken out is lost ([`Record::Lost`]).
    fn lost(&self) -> bool {
        matches!(self.record(), Record::Lost(_))
    }

    /// The keys the newest copy that reads as a vault is sealed to: none
    /// where no copy is kept, the vault was accepted as not there, or the
    /// newest does not read -- every key the vault is sealed to is then one
    /// the vault this computer wrote last is not sealed to.
    fn newest_recipients(&self) -> BTreeSet<String> {
        self.newest()
            .and_then(|(_, newest)| recipients_of(Some(newest)).ok())
            .unwrap_or_default()
    }

    /// The record of the keys taken out written anew where it is lost, from
    /// the copies kept: each key a copy before the newest is sealed to and
    /// the newest is not, a write here having taken it out -- its holder
    /// not named, when and by whom not known. A write that takes a key out
    /// lets go every copy sealed to it, so a copy shows one only where an
    /// acceptance kept it; every other key the record kept is forgotten.
    fn rebuilt(&self) -> BTreeMap<String, Removal> {
        let newest = self.newest_recipients();
        self.texts
            .iter()
            .flatten()
            .skip(1)
            .filter_map(|older| recipients_of(Some(older)).ok())
            .flatten()
            .filter(|fingerprint| !newest.contains(fingerprint))
            .map(|fingerprint| {
                let removal = Removal {
                    holder: String::new(),
                    removed: None,
                    by: String::new(),
                };
                (fingerprint, removal)
            })
            .collect()
    }

    /// The newest copy kept: its file and its text, [`NONE`] where the
    /// vault was accepted as not there.
    pub(crate) fn newest(&self) -> Option<(&Path, &str)> {
        self.paths
            .iter()
            .zip(&self.texts)
            .find_map(|(path, text)| Some((path.as_path(), text.as_deref()?)))
    }

    /// The files that keep `text`, the vault about to be written in the
    /// place of `before` -- none where there is no vault -- as the newest
    /// copy, and the keys it takes out of the vault: the copies before it
    /// moved one place back and the oldest let go, each one sealed to a key
    /// the vault written now is not sealed to not carried on; and every key
    /// `before` is sealed to and `text` is not kept as taken out, each with
    /// its holder, the day and by whom, as `taking` says -- asked only where a
    /// key is taken out -- and every key `text` is sealed to and `before` is
    /// not, an admission written here, no longer. A record of them that is
    /// lost is written anew: every write but a restore's is refused before
    /// it, and a restore puts back the vault this computer wrote last. Where
    /// the vault is made anew, none was there when its lock was taken: the
    /// copies of a vault that is no more are none of this one's. No copy
    /// where `text` is the newest already.
    ///
    /// # Errors
    ///
    /// `text` or `before` that does not read as a project's vault, or
    /// `taking`'s error.
    pub(crate) fn keeping(
        &self,
        text: &str,
        before: Option<&str>,
        taking: impl FnOnce() -> Result<Taking, Error>,
    ) -> Result<Vec<Replacement>, Error> {
        use std::collections::btree_map::Entry;

        let recipients = recipients_of(Some(text)).context("reading the vault written")?;
        let was = recipients_of(before).context("reading the vault it is written over")?;
        let mut taken = match self.record() {
            Record::Kept(taken) => taken,
            Record::Lost(_) => self.rebuilt(),
        };
        let out_now: Vec<&String> = was.difference(&recipients).collect();
        if !out_now.is_empty() {
            let taking = taking()?;
            for fingerprint in out_now {
                let holder = taking.holders.get(fingerprint);
                match taken.entry(fingerprint.clone()) {
                    // Taken out before -- a vault put back, taken out again
                    // by a restore -- it keeps when and by whom, and a
                    // holder the file names no more the name it had.
                    Entry::Occupied(mut kept) => {
                        if let Some(holder) = holder {
                            holder.clone_into(&mut kept.get_mut().holder);
                        }
                    }
                    Entry::Vacant(place) => {
                        place.insert(Removal {
                            holder: holder.cloned().unwrap_or_default(),
                            removed: Some(taking.on),
                            by: taking.by.clone(),
                        });
                    }
                }
            }
        }
        for admitted in recipients.difference(&was) {
            taken.remove(admitted);
        }
        let mut replacements = self.copies_keeping(text, &recipients, before.is_none());
        replacements.extend(self.taken_out.changed_to(&taken)?);
        Ok(replacements)
    }

    /// The copies of [`Written::keeping`]: nothing where `text` is the
    /// newest already.
    fn copies_keeping(
        &self,
        text: &str,
        recipients: &BTreeSet<String>,
        anew: bool,
    ) -> Vec<Replacement> {
        if self.texts[0].as_deref() == Some(text) {
            return Vec::new();
        }
        let carried = self
            .texts
            .iter()
            .flatten()
            .filter(|_| !anew)
            .filter(|kept| {
                project::read(kept).is_ok_and(|sealed| {
                    sealed
                        .recipients()
                        .all(|recipient| recipients.contains(recipient))
                })
            })
            .take(KEPT - 1)
            .cloned();
        let mut after: [Option<String>; KEPT] = [Some(text.to_owned()), None, None];
        for (place, kept) in after.iter_mut().skip(1).zip(carried) {
            *place = Some(kept);
        }
        self.changed_to(after)
    }

    /// The files that make the copies hold `after`: one for each that
    /// changes.
    fn changed_to(&self, after: [Option<String>; KEPT]) -> Vec<Replacement> {
        self.paths
            .iter()
            .zip(&self.texts)
            .zip(after)
            .filter(|((_, before), after)| *before != after)
            .map(|((path, before), after)| Replacement {
                path: path.clone(),
                before: before.clone(),
                after,
                mode: PRIVATE,
            })
            .collect()
    }

    /// The files that put the copies and the keys taken out back as `found`
    /// held them: what a vault's founding taken back takes back with it.
    pub(crate) fn back_to(&self, found: &Self) -> Vec<Replacement> {
        let mut replacements = self.changed_to(found.texts.clone());
        if self.taken_out.text != found.taken_out.text {
            replacements.push(Replacement {
                path: self.taken_out.path.clone(),
                before: self.taken_out.text.clone(),
                after: found.taken_out.text.clone(),
                mode: PRIVATE,
            });
        }
        replacements
    }

    /// What `atomos vault accept` makes of the copies where the vault beside
    /// the project whose file is `project` holds `vault`: it, or [`NONE`]
    /// where it is not there, the newest, and every copy before kept one
    /// place back -- the one it holds already, the one past the last
    /// [`KEPT`] and one that is no vault let go. Moved, no copy is sealed to
    /// a key it was not sealed to. Every key taken out here that `vault` is
    /// sealed to is given the vault back: taken off the keys taken out.
    /// Where their record is lost, it is written anew from the copies kept
    /// ([`Written::rebuilt`]), and every key `vault` is sealed to that the
    /// newest copy is not is given the vault back: whether a write here took
    /// it out is known only where a copy shows it.
    ///
    /// # Errors
    ///
    /// A vault that does not read as a project's vault.
    pub(crate) fn accepting(
        &self,
        project: &Path,
        vault: Option<&str>,
    ) -> Result<Accepting, Error> {
        let path = super::beside(project);
        let recipients =
            recipients_of(vault).with_context(|| format!("reading {}", path.display()))?;
        let (mut taken, lost) = match self.record() {
            Record::Kept(taken) => (taken, None),
            Record::Lost(loss) => (self.rebuilt(), Some(loss)),
        };
        let given_back: Vec<Given> = if lost.is_some() {
            let newest = self.newest_recipients();
            recipients
                .difference(&newest)
                .map(|fingerprint| Given {
                    fingerprint: fingerprint.clone(),
                    holder: String::new(),
                    // Where a copy kept shows a write here took it out.
                    removal: taken.remove(fingerprint),
                })
                .collect()
        } else {
            recipients
                .iter()
                .filter_map(|fingerprint| {
                    let removal = taken.remove(fingerprint)?;
                    Some(Given {
                        fingerprint: fingerprint.clone(),
                        holder: removal.holder.clone(),
                        removal: Some(removal),
                    })
                })
                .collect()
        };
        let first = vault.unwrap_or(NONE);
        let in_step = matches!(self.standing(project, vault), Ok(Standing::InStep));
        let mut after: [Option<String>; KEPT] = [Some(first.to_owned()), None, None];
        let mut kept = Vec::new();
        let mut let_go = Vec::new();
        let mut places = after.iter_mut().zip(&self.paths).skip(1);
        for (from, text) in self.paths.iter().zip(&self.texts) {
            let Some(text) = text else { continue };
            if text == first {
                continue;
            }
            if text == NONE || project::read(text).is_err() {
                let_go.push(from.clone());
                continue;
            }
            match places.next() {
                Some((place, to)) => {
                    *place = Some(text.clone());
                    kept.push(to.clone());
                }
                None => let_go.push(from.clone()),
            }
        }
        // In step, nothing is accepted: none of them changes.
        let replacements = if in_step {
            Vec::new()
        } else {
            let mut replacements = self.changed_to(after);
            replacements.extend(self.taken_out.changed_to(&taken)?);
            replacements
        };
        Ok(Accepting {
            in_step,
            there: vault.is_some(),
            replacements,
            kept,
            let_go,
            given_back,
            lost: lost.map(|_| taken.into_keys().collect()),
        })
    }

    /// The record of the keys taken out taken away, where its file holds
    /// bytes that are no UTF-8 text and `replacements` write it anew -- as
    /// only a restore or an acceptance the person at the terminal confirmed
    /// by the record's name does: the one writer holds every file to the
    /// text it read, and would refuse it as changed. Taken away only where
    /// it holds still the bytes it was read with; a write that fails after
    /// leaves it not there, lost as before.
    ///
    /// # Errors
    ///
    /// A record changed since it was read, or one that cannot be taken away.
    pub(crate) fn unreadable_taken_away(
        &mut self,
        replacements: &[Replacement],
    ) -> Result<(), Error> {
        let path = &self.taken_out.path;
        let written_anew = replacements
            .iter()
            .any(|replacement| replacement.path == *path);
        let Some(read) = self.taken_out.unreadable.as_ref().filter(|_| written_anew) else {
            return Ok(());
        };
        let now = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        anyhow::ensure!(
            now == *read,
            "{} changed since it was read, and nothing was written",
            path.display()
        );
        crate::admin::taken_away(path)?;
        self.taken_out.unreadable = None;
        Ok(())
    }

    /// The copies and the keys taken out as `replacements`, put in place,
    /// left them.
    pub(crate) fn wrote(&mut self, replacements: &[Replacement]) {
        for replacement in replacements {
            if let Some(at) = self.paths.iter().position(|path| *path == replacement.path) {
                self.texts[at].clone_from(&replacement.after);
            } else if replacement.path == self.taken_out.path {
                self.taken_out.text.clone_from(&replacement.after);
            }
        }
    }

    /// Where the vault beside the project whose file is `project`, which
    /// holds `vault` -- none where it is not there -- stands to the newest
    /// copy and to the keys taken out: one sealed to a key taken out here
    /// is [`Standing::Readmitted`], whatever the copies say; one in step
    /// with the copies whose record of the keys taken out is lost is
    /// [`Standing::Unrecorded`].
    ///
    /// # Errors
    ///
    /// The vault, or the newest copy, that does not read as a project's
    /// vault -- the copy said with the way out: the vault accepted as it
    /// is.
    pub(crate) fn standing(&self, project: &Path, vault: Option<&str>) -> Result<Standing, Error> {
        let path = super::beside(project);
        let taken = match self.record() {
            Record::Kept(taken) => taken,
            // What the copies find is said first: its restore or its
            // acceptance writes the record anew with it.
            Record::Lost(loss) => {
                let standing = self.by_the_copies(project, vault)?;
                return Ok(if standing == Standing::InStep {
                    Standing::Unrecorded(loss)
                } else {
                    standing
                });
            }
        };
        if let Some(text) = vault.filter(|_| !taken.is_empty()) {
            let sealed =
                project::read(text).with_context(|| format!("reading {}", path.display()))?;
            let keys: Vec<String> = sealed
                .recipients()
                .filter_map(|fingerprint| {
                    let removal = taken.get(fingerprint)?;
                    Some(key_said(fingerprint, &removal.holder))
                })
                .collect();
            if !keys.is_empty() {
                return self.readmitted(keys, &sealed);
            }
        }
        self.by_the_copies(project, vault)
    }

    /// Where the vault beside the project whose file is `project`, which
    /// holds `vault`, stands to the newest copy alone: by the names in the
    /// clear.
    ///
    /// # Errors
    ///
    /// As [`Written::standing`].
    fn by_the_copies(&self, project: &Path, vault: Option<&str>) -> Result<Standing, Error> {
        let path = super::beside(project);
        let Some((copy, newest)) = self.newest() else {
            return Ok(Standing::InStep);
        };
        if vault == Some(newest) || newest == NONE {
            return Ok(Standing::InStep);
        }
        let newest_read = project::read(newest).with_context(|| {
            format!(
                "reading {}, which is no vault this computer wrote: {} keeps the vault as it is \
                 and lets that copy go",
                copy.display(),
                accept_of(project)
            )
        })?;
        let Some(text) = vault else {
            return Ok(Standing::Older {
                copy: copy.to_owned(),
                apart: project::Apart {
                    only_there: newest_read
                        .names()
                        .map(str::to_owned)
                        .chain(newest_read.compartments().map(Compartment::name))
                        .collect(),
                    ..project::Apart::default()
                },
                there: false,
            });
        };
        let apart = project::read(text)
            .with_context(|| format!("reading {}", path.display()))?
            .apart(&newest_read);
        let earlier = self.texts.iter().flatten().skip(1).any(|kept| kept == text);
        Ok(if earlier {
            Standing::Older {
                copy: copy.to_owned(),
                apart,
                there: true,
            }
        } else if apart.only_there.is_empty() {
            Standing::InStep
        } else {
            Standing::Lacking {
                copy: copy.to_owned(),
                apart,
            }
        })
    }

    /// [`Standing::Readmitted`] of `vault`, sealed again to `keys`, each
    /// said: what the newest copy, the vault to put back in its place, holds
    /// apart from it -- none where none is kept.
    ///
    /// # Errors
    ///
    /// The newest copy that does not read as a project's vault.
    fn readmitted(&self, keys: Vec<String>, vault: &project::Sealed) -> Result<Standing, Error> {
        let copy = match self.newest() {
            Some((copy, newest)) if newest != NONE => {
                let newest =
                    project::read(newest).with_context(|| format!("reading {}", copy.display()))?;
                Some((copy.to_owned(), vault.apart(&newest)))
            }
            _ => None,
        };
        Ok(Standing::Readmitted { keys, copy })
    }
}

/// Every copy kept of the vault at `vault` taken away, each by its name:
/// what a test that lays a project's vault down by hand, as no command
/// does, takes with it, so that what it lays is held to no copy. The keys
/// taken out stay: no such test lays a vault sealed to one.
#[cfg(test)]
pub(crate) fn forgotten(vault: &Path) {
    let written = Written::read(vault).expect("the copies");
    for (path, _) in written
        .paths
        .iter()
        .zip(&written.texts)
        .filter(|(_, text)| text.is_some())
    {
        std::fs::remove_file(path).expect("a copy taken away");
    }
}

/// Where the project's vault stands to the newest copy this computer kept
/// of it, and to the keys its writes took out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Sealed to no key taken out here, and nothing kept, the vault the
    /// newest copy, or one that holds every entry and compartment the
    /// newest holds -- written since on another computer, or by hand.
    InStep,
    /// The vault one this computer wrote before the newest, or not there:
    /// put back, the newest to take its place whole.
    Older {
        /// The newest copy.
        copy: PathBuf,
        /// What the vault holds apart from it.
        apart: project::Apart,
        /// Whether a vault is there.
        there: bool,
    },
    /// The vault lacks an entry or a compartment the newest copy holds, and
    /// is none this computer wrote: put back to one before, or written apart
    /// from it on another computer -- what it lacks to be put back into it,
    /// what it holds kept.
    Lacking {
        /// The newest copy.
        copy: PathBuf,
        /// What the vault holds apart from it: `only_there` is what it
        /// lacks, never empty.
        apart: project::Apart,
    },
    /// The vault is sealed to a key a write on this computer took out of it
    /// (decision 0057: leaving rotates what the leaver could read): put
    /// back -- by a revert, a copy laid back -- or the key admitted again on
    /// another computer, which this computer cannot tell apart; the newest
    /// copy to take its place whole, or the key given the vault back.
    Readmitted {
        /// Each key, said with its holder.
        keys: Vec<String>,
        /// The newest copy, and what the vault holds apart from it; none
        /// where none is kept.
        copy: Option<(PathBuf, project::Apart)>,
    },
    /// The vault is in step with the newest copy, and the record of the
    /// keys a write here took out of it is lost: a vault sealed again to one
    /// of them is not found until it is put back from a backup, or written
    /// anew by `atomos vault accept`.
    Unrecorded(Loss),
}

impl Standing {
    /// Refused as [`Standing::held`] says where `atomos vault restore` has
    /// nothing to put back in the vault's place: one sealed again to a key
    /// taken out here, where this computer keeps no vault it wrote, or one
    /// in step whose record of the keys taken out is lost.
    ///
    /// # Errors
    ///
    /// As said.
    fn restorable(&self, project: &Path) -> Result<(), Error> {
        match self {
            Self::Readmitted { copy: None, .. } | Self::Unrecorded(_) => self.held(project),
            _ => Ok(()),
        }
    }

    /// Refused, in one sentence, where the vault beside the project whose
    /// file is `project` is not in step with the newest copy: what it is,
    /// and the two commands that settle it -- the newest state put back, or
    /// the vault kept as it is.
    ///
    /// # Errors
    ///
    /// As said.
    pub(crate) fn held(&self, project: &Path) -> Result<(), Error> {
        let vault = super::beside(project);
        let restore = format!("`atomos vault restore -p {}`", project.display());
        let accept = accept_of(project);
        let older = "the last one kept as an older copy";
        match self {
            Self::InStep => Ok(()),
            Self::Older {
                copy, there: false, ..
            } => anyhow::bail!(
                "{} is not there, and {} keeps the vault this computer wrote last: {restore} \
                 puts it back (`--dry-run` says what comes back), or, where it was taken away \
                 to start anew, {accept} keeps that there is none, {older}",
                vault.display(),
                copy.display()
            ),
            Self::Older { copy, .. } => anyhow::bail!(
                "{} is a vault this computer wrote before the last one, which {} keeps: it was \
                 put back, and {restore} puts the last one back in its place (`--dry-run` says \
                 what comes back), or, where it was put back on purpose, {accept} keeps it as it \
                 is, {older}",
                vault.display(),
                copy.display()
            ),
            Self::Lacking { copy, apart } if apart.only_here.is_empty() => anyhow::bail!(
                "{} lacks {}, which the vault this computer wrote last holds ({}): it was put \
                 back to one before, or what it lacks was deleted on another computer, and \
                 {restore} puts it back into it (`--dry-run` says what comes back), or, where it \
                 was deleted on purpose, {accept} keeps it as it is, {older}",
                vault.display(),
                listed(&apart.only_there),
                copy.display()
            ),
            Self::Lacking { copy, apart } => anyhow::bail!(
                "{} lacks {}, which the vault this computer wrote last holds ({}), and holds {}, \
                 which that one lacks: the two were written apart, and nothing is merged until \
                 {restore} puts back what it lacks and keeps what it holds (`--dry-run` says \
                 both), or, where what it lacks was deleted on purpose, {accept} keeps it as it \
                 is, {older}",
                vault.display(),
                listed(&apart.only_there),
                copy.display(),
                listed(&apart.only_here)
            ),
            Self::Readmitted { keys, copy } => readmitted(project, keys, copy.as_ref()),
            Self::Unrecorded(loss) => unrecorded(project, loss),
        }
    }
}

/// [`Standing::held`] of a vault beside the project whose file is
/// `project` sealed to `keys` again, each said, taken out here; `copy` the
/// newest kept, none where none is.
///
/// # Errors
///
/// Always: the refusal.
fn readmitted(
    project: &Path,
    keys: &[String],
    copy: Option<&(PathBuf, project::Apart)>,
) -> Result<(), Error> {
    let vault = super::beside(project);
    let restore = format!("`atomos vault restore -p {}`", project.display());
    let accept = accept_of(project);
    let given = format!(
        "{} is sealed to {}, which a write on this computer took out of it ({} \
         keeps that): it was sealed to {} again -- by a revert or a copy put back, \
         or by an admission made on another computer, which this computer cannot \
         tell apart --",
        vault.display(),
        listed(keys),
        taken_out_at(&vault).display(),
        if keys.len() == 1 { "it" } else { "them" }
    );
    let give_back = format!(
        "where {} admitted again on purpose, {accept} gives {} the vault back, once \
         {} typed at a terminal",
        if keys.len() == 1 {
            "it was"
        } else {
            "they were"
        },
        if keys.len() == 1 { "it" } else { "them" },
        if keys.len() == 1 {
            "its holder's name is"
        } else {
            "each holder's name is"
        }
    );
    match copy {
        Some((copy, _)) => anyhow::bail!(
            "{given} and {restore} puts the vault this computer wrote last, which {} \
             keeps, back in its place (`--dry-run` says what comes back), or, \
             {give_back}, the last one kept as an older copy",
            copy.display()
        ),
        None => anyhow::bail!(
            "{given} and this computer keeps no vault it wrote to put back in its \
             place: {give_back}"
        ),
    }
}

/// [`Standing::held`] of a vault in step beside the project whose file is
/// `project`, the record of the keys taken out of which is lost as `loss`
/// says.
///
/// # Errors
///
/// Always: the refusal.
fn unrecorded(project: &Path, loss: &Loss) -> Result<(), Error> {
    let record = taken_out_at(&super::beside(project));
    let anew = format!(
        "{} writes it anew from the copies kept once the word {} is typed at a \
         terminal, giving up every key it kept that no copy shows -- naming each \
         key the vault is sealed to that the vault this computer wrote last is \
         not, which it gives the vault back once its holder's name is typed",
        accept_of(project),
        record_word(&super::beside(project))
    );
    match loss {
        Loss::Gone => anyhow::bail!(
            "{} is not there, and this computer keeps the vault it wrote last beside \
             it, with which it is written: it names the keys a write here took out \
             of the project's vault, and without it a vault sealed to one again is \
             not found -- it was taken away, or this computer last wrote the vault \
             with an atomos from before 2027-01-01, which kept it only where a key \
             was taken out -- and nothing is written until the keys directory is \
             put back from its backup, or {anew}",
            record.display()
        ),
        Loss::Older => anyhow::bail!(
            "line 1 of {} is the form an atomos from before 2027-01-01 wrote, which is \
             not read (decision 0082): it names the keys a write here took out of the \
             project's vault, without when and by whom and without the closing line \
             that finds it cut off, and nothing is written until {anew}",
            record.display()
        ),
        Loss::Damaged(why) => anyhow::bail!(
            "reading {}, the keys this computer took out of the project's vault, \
             which atomos alone writes: {why} -- it was changed by hand or damaged, \
             and nothing is written until the keys directory is put back from its \
             backup, or {anew}",
            record.display()
        ),
    }
}

/// Where the keys taken out of the vault at `vault` are kept ([`TakenOut`]).
fn taken_out_at(vault: &Path) -> PathBuf {
    let name = vault.file_name().unwrap_or_default().to_string_lossy();
    crate::material::beside(vault).join(format!("{name}.{TAKEN_OUT}"))
}

/// The command that keeps the vault beside the project whose file is
/// `project` as it is, as a refusal names it.
fn accept_of(project: &Path) -> String {
    format!("`atomos vault accept -p {}`", project.display())
}

/// What `atomos vault accept` makes of the copies ([`Written::accepting`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Accepting {
    /// Whether the vault is in step with the newest copy already: nothing
    /// to accept.
    pub(super) in_step: bool,
    /// Whether a vault is there to keep, or that there is none.
    pub(super) there: bool,
    /// The files that make the copies so: none where it is in step.
    pub(super) replacements: Vec<Replacement>,
    /// Where each copy kept goes, newest first.
    pub(super) kept: Vec<PathBuf>,
    /// Each copy let go, by where it was.
    pub(super) let_go: Vec<PathBuf>,
    /// Each key given the vault back: taken out here and sealed to again,
    /// or, where the record of the keys taken out is lost, one the vault
    /// this computer wrote last is not sealed to.
    pub(super) given_back: Vec<Given>,
    /// Where the record of the keys taken out is lost, which the acceptance
    /// writes anew from the copies kept ([`Written::rebuilt`]): the keys it
    /// is written with, by their fingerprints; none where it is kept.
    pub(super) lost: Option<Vec<String>>,
}

/// A key `atomos vault accept` gives the vault back: one the vault is
/// sealed to and a write here took out of it, or, where the record of the
/// keys taken out is lost, one the vault this computer wrote last is not
/// sealed to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Given {
    /// Its fingerprint, as the vault names its recipients.
    fingerprint: String,
    /// Who holds it: as the record names them, or where it names nobody,
    /// as the project's file does ([`Accepting::named`]); empty where
    /// neither does.
    holder: String,
    /// When and by whom a write here took it out; none where the record is
    /// lost.
    removal: Option<Removal>,
}

/// It said, with what the record knows of it: `ada (SHA256:...), taken
/// out here on 2027-01-01 by carl`.
impl std::fmt::Display for Given {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key = key_said(&self.fingerprint, &self.holder);
        match &self.removal {
            Some(Removal {
                removed: Some(removed),
                by,
                ..
            }) if by.is_empty() => write!(formatter, "{key}, taken out here on {removed}"),
            Some(Removal {
                removed: Some(removed),
                by,
                ..
            }) => write!(formatter, "{key}, taken out here on {removed} by {by}"),
            Some(Removal { removed: None, .. }) => write!(
                formatter,
                "{key}, taken out here as a copy kept showed where its record was lost -- when \
                 and by whom not known"
            ),
            None => write!(
                formatter,
                "{key}, whom the vault this computer wrote last is not sealed to -- whether a \
                 write here took it out is not known, its record being lost"
            ),
        }
    }
}

impl Given {
    /// What the person at the terminal types to give it the vault back:
    /// its holder's name, `recovery` for the recovery key as an admission
    /// by it is written, or, where nobody is named for it, its fingerprint.
    /// Escaped as the terminal shows another's text (CONTRIBUTING §6b):
    /// [`atomos_tui::confirm`] says it as it is, and a fingerprint is the
    /// vault's, which reads any word after `SHA256:` -- a control
    /// character in it is typed as it is shown.
    fn word(&self) -> String {
        let word = if self.holder == crate::admin::RECOVERY {
            atomos_config::schema::recovery::BY
        } else if self.holder.is_empty() {
            &self.fingerprint
        } else {
            &self.holder
        };
        atomos_terminal_text::Foreign::new(word.as_bytes()).escaped()
    }
}

/// `given`, each as it is said ([`Given`]'s `Display`), joined by a
/// semicolon between two.
fn joined(given: &[Given]) -> String {
    given
        .iter()
        .map(Given::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

impl Accepting {
    /// Each key it gives the vault back that the record names nobody for
    /// named as the project's file whose file is `project` names it now --
    /// read only where one is so.
    ///
    /// # Errors
    ///
    /// A project's file that cannot be read, or does not read.
    fn named(&mut self, project: &Path) -> Result<(), Error> {
        if self.given_back.iter().all(|given| !given.holder.is_empty()) {
            return Ok(());
        }
        let holders = super::holders(project)?;
        for given in &mut self.given_back {
            if let (true, Some(holder)) = (given.holder.is_empty(), holders.get(&given.fingerprint))
            {
                holder.clone_into(&mut given.holder);
            }
        }
        Ok(())
    }

    /// What accepting it does that only a word typed at a terminal
    /// confirms, in the project whose file is `project`, said: the record
    /// of the keys taken out, lost, written anew from the copies and every
    /// other key it kept forgotten; and each key given the vault back.
    /// Empty where it does neither.
    fn at_stake(&self, project: &Path) -> String {
        let vault = super::beside(project);
        let mut said = Vec::new();
        if let Some(kept) = &self.lost {
            said.push(format!(
                "{} is lost, and accepting writes it anew {}: every other key a write here took \
                 out is forgotten, and a vault sealed to one of them again is not found",
                taken_out_at(&vault).display(),
                rows_kept(kept)
            ));
        }
        if !self.given_back.is_empty() {
            said.push(format!(
                "{} is sealed to {}: accepting gives {} the vault back",
                vault.display(),
                joined(&self.given_back),
                if self.given_back.len() == 1 {
                    "it"
                } else {
                    "them"
                }
            ));
        }
        said.join("; ")
    }

    /// Each word the person at the terminal types, in the order asked, for
    /// the vault at `vault`: the record's ([`record_word`]) where it is
    /// lost, then each key's ([`Given::word`]).
    fn words(&self, vault: &Path) -> Vec<String> {
        self.lost
            .iter()
            .map(|_| record_word(vault))
            .chain(self.given_back.iter().map(Given::word))
            .collect()
    }

    /// Refused where it writes a lost record of the keys taken out anew, or
    /// gives a key the vault back, and nobody is there (`--yes`), in the
    /// project whose file is `project`: each is confirmed by its word typed
    /// at a terminal alone.
    ///
    /// # Errors
    ///
    /// As said, naming the next step.
    fn unattended(&self, project: &Path) -> Result<(), Error> {
        anyhow::ensure!(
            self.lost.is_none() && self.given_back.is_empty(),
            "--yes says nobody is there, and {}, which {} typed at a terminal alone confirms, and \
             nothing was accepted -- run {} at a terminal, without --yes",
            self.at_stake(project),
            names_typed(&self.words(&super::beside(project))),
            accept_of(project)
        );
        Ok(())
    }

    /// What the person at the terminal confirmed, asked as `ask` asks it --
    /// [`atomos_tui::confirm`] -- in the project whose file is `project`:
    /// first, where the record of the keys taken out is lost, its writing
    /// anew, by the record's name typed ([`record_word`]); then each key it
    /// gives the vault back, by its holder's name typed ([`Given::word`]).
    ///
    /// # Errors
    ///
    /// Another word typed, none, or no terminal to ask at: nothing was
    /// accepted.
    fn confirmed(&self, project: &Path, output: &Output, ask: Ask<'_>) -> Result<Confirmed, Error> {
        let vault = super::beside(project);
        let mut confirmed = Confirmed::default();
        if let Some(kept) = &self.lost {
            let record = taken_out_at(&vault);
            let said = format!(
                "{} is lost: accepting writes it anew {}, and every other key a write here took \
                 out is forgotten -- a vault sealed to one of them again is then not found.",
                record.display(),
                rows_kept(kept)
            );
            asked(
                (project, Settling::Accept, output, ask),
                &said,
                &record_word(&vault),
                &format!("{} is lost, and accepting writes it anew", record.display()),
            )?;
            confirmed.record = true;
        }
        for given in &self.given_back {
            let said = format!(
                "{} is sealed to {given}: accepting gives it the vault back, and every secret in \
                 it, and every one put in it after, opens with that key again.",
                vault.display(),
            );
            asked(
                (project, Settling::Accept, output, ask),
                &said,
                &given.word(),
                &format!(
                    "{} is sealed to {given}: accepting gives it the vault back",
                    vault.display()
                ),
            )?;
            confirmed.keys.insert(given.fingerprint.clone());
        }
        Ok(confirmed)
    }

    /// It said as a summary of the vault at `vault` -- `rehearsed`, as what
    /// would be done -- or that nothing is to be accepted, where it is in
    /// step.
    fn said(&self, output: &Output, vault: &Path, rehearsed: bool) {
        let mut summary = Summary::new(match (self.in_step, rehearsed) {
            (true, _) => "Nothing to accept",
            (false, true) => "Vault would be accepted",
            (false, false) => "Vault accepted",
        });
        summary.row(["Vault", &vault.display().to_string()]);
        if self.in_step {
            summary.row([
                "Holds",
                "everything the vault this computer wrote last holds",
            ]);
        } else {
            summary.row([
                "Kept as the last written",
                if self.there {
                    "the vault as it is"
                } else {
                    "that there is none"
                },
            ]);
            let paths = |paths: &[PathBuf]| {
                listed(
                    &paths
                        .iter()
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>(),
                )
            };
            summary.row(["Kept as older", &paths(&self.kept)]);
            summary.row(["Let go", &paths(&self.let_go)]);
            if !self.given_back.is_empty() {
                summary.row(["Given the vault back", &joined(&self.given_back)]);
            }
            if let Some(kept) = &self.lost {
                summary.row([
                    "Keys taken out here",
                    &format!(
                        "their record, which was lost, written anew {}: every other key it kept \
                         given up",
                        rows_kept(kept)
                    ),
                ]);
            }
            let words = self.words(vault);
            if rehearsed && !words.is_empty() {
                summary.row([
                    "Asked when it runs",
                    &format!("{}, typed at a terminal", names_typed(&words)),
                ]);
            }
        }
        output.summary(&summary);
    }
}

/// What a person types, each of `words`, said: `the word ada`, `each of
/// the words ada and carl`.
fn names_typed(words: &[String]) -> String {
    match words {
        [one] => format!("the word {one}"),
        _ => format!("each of the words {}", listed(words)),
    }
}

/// What the person at the terminal confirmed of an acceptance
/// ([`Accepting::confirmed`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Confirmed {
    /// Whether the record of the keys taken out, lost, is written anew.
    record: bool,
    /// Each key given the vault back, by its fingerprint.
    keys: BTreeSet<String>,
}

/// The word the person at the terminal types to write the lost record of
/// the keys taken out of the vault at `vault` anew: its file's name,
/// escaped as the terminal shows another's text (CONTRIBUTING §6b).
fn record_word(vault: &Path) -> String {
    let record = taken_out_at(vault);
    let name = record.file_name().unwrap_or_default().to_string_lossy();
    atomos_terminal_text::Foreign::new(name.as_bytes()).escaped()
}

/// The keys a lost record of the keys taken out is written anew with,
/// `kept` by their fingerprints ([`Written::rebuilt`]), said: `without a
/// row`, or with each, as the copies kept show them.
fn rows_kept(kept: &[String]) -> String {
    if kept.is_empty() {
        "without a row".to_owned()
    } else {
        format!(
            "with {}, which a vault this computer wrote before the last is sealed to and the \
             last is not",
            listed(kept)
        )
    }
}

/// The command that asks a word typed before it settles a vault not in
/// step: `atomos vault accept` or `atomos vault restore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settling {
    /// `atomos vault accept` ([`accept`]).
    Accept,
    /// `atomos vault restore` ([`restore`]).
    Restore,
}

impl Settling {
    /// What it does, said where nothing was: `accepted`, `restored`.
    fn done(self) -> &'static str {
        match self {
            Self::Accept => "accepted",
            Self::Restore => "restored",
        }
    }

    /// It, run for the project whose file is `project`, as a refusal names
    /// it.
    fn of(self, project: &Path) -> String {
        match self {
            Self::Accept => accept_of(project),
            Self::Restore => format!("`atomos vault restore -p {}`", project.display()),
        }
    }
}

/// `said` asked at the terminal by `settling`, in the project whose file
/// is `project`, as `ask` asks it -- escaped, the person's answer `word`
/// typed in full -- and what it confirms, `stake`, said where it is not
/// confirmed.
///
/// # Errors
///
/// Another word typed, none, or no terminal to ask at, with the next step:
/// nothing was done.
fn asked(
    (project, settling, output, ask): (&Path, Settling, &Output, Ask<'_>),
    said: &str,
    word: &str,
    stake: &str,
) -> Result<(), Error> {
    // Shown on the terminal, where another's text -- a path -- acts unless
    // escaped (CONTRIBUTING §6b).
    let question = atomos_terminal_text::Foreign::new(said.as_bytes()).escaped();
    let done = settling.done();
    match output.suspended(|| ask(&question, word)) {
        Ok(true) => Ok(()),
        Ok(false) => {
            anyhow::bail!("not confirmed -- {word} was not typed -- and nothing was {done}")
        }
        // No terminal: what `atomos_tui` says of --yes is not so here, and
        // the next step is said in its place.
        Err(atomos_tui::Error::Unattended(_)) => anyhow::bail!(
            "there is no terminal to ask at, and {stake}, which the word {word} typed at a \
             terminal alone confirms, and nothing was {done} -- run {} at a terminal",
            settling.of(project)
        ),
        Err(asked) => Err(Error::new(asked).context(format!(
            "nothing was {done}: the word {word} was asked for at the terminal"
        ))),
    }
}

/// A question a person answers by typing a word, asked as
/// [`atomos_tui::confirm`] asks it at the terminal: whether it was typed.
type Ask<'a> = &'a dyn Fn(&str, &str) -> Result<bool, atomos_tui::Error>;

/// `names`, said as a list: `a`, `a and b`, `a, b and c`.
fn listed(names: &[String]) -> String {
    match names {
        [] => "nothing".to_owned(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Refused where the project's vault beside the project whose file is
/// `project` is not in step with the vault this computer wrote last
/// ([`Standing::held`]): what a build, a test and a publication hold it to
/// before they write anything. By the names in the clear, asking nothing;
/// nothing to hold where no copy is kept.
///
/// # Errors
///
/// As [`Standing::held`], or a vault or a copy that cannot be read.
pub(crate) fn held_to_written(project: &Path) -> Result<(), Error> {
    judged(project, as_found(&super::beside(project))?)
}

/// [`held_to_written`] of the vault beside the project whose file is
/// `project`, `found` as read without its lock. A vault found not in step
/// is judged again under the lock, from what it holds then: a write
/// another command makes between the two reads without it -- one that
/// deletes or renames an entry among them -- would otherwise be taken for
/// a vault put back.
///
/// # Errors
///
/// As [`held_to_written`].
pub(super) fn judged(project: &Path, found: (Written, Option<String>)) -> Result<(), Error> {
    let (written, text) = found;
    if written.standing(project, text.as_deref())? == Standing::InStep {
        return Ok(());
    }
    let guard = Guard::taken(project)?;
    guard
        .written
        .standing(project, guard.read.as_deref())?
        .held(project)
}

/// The copies kept of the vault at `vault` and the vault's text -- none
/// where it is not there -- read without its lock: what is judged without
/// it, and judged again under it where it is not in step ([`judged`]).
///
/// # Errors
///
/// A copy or the vault that is there and cannot be read.
fn as_found(vault: &Path) -> Result<(Written, Option<String>), Error> {
    Ok((Written::read(vault)?, read_if_there(vault)?))
}

/// What the file at `path` holds; none where it is not there.
///
/// # Errors
///
/// A file that is there and cannot be read.
fn read_if_there(path: &Path) -> Result<Option<String>, Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

/// `atomos vault restore`: the project's vault beside the project whose
/// file is `project` put back as this computer wrote it last. A vault it
/// wrote before the last one, none, or one sealed to a key a write here
/// took out of it is given the last one whole, as it was sealed -- refused
/// where none is kept; one that lacks what the last one holds and is none
/// it wrote is given what it lacks, each entry and compartment opened from
/// the copy and sealed into it, and keeps what it holds. Under
/// `--dry-run`, said by the names in the clear, asking nothing.
///
/// The copy is a vault of this project as its file says it now -- held to
/// its anchor, as every vault opened is -- or refused, never put back: a
/// copy of another project's vault, or of this one's from after a change
/// of its administrators the project's file was put back from.
///
/// Where the record of the keys taken out is lost, it is written anew
/// ([`Written::keeping`]) only once the person at the terminal typed its
/// name ([`record_word`]), asked before the passphrase, as an acceptance
/// asks it: under `--yes`, rehearsed too, or with no terminal, refused,
/// naming the next step, and nothing is written.
///
/// # Errors
///
/// A vault or a copy that cannot be read or opened, a copy of another
/// project's, the lost record's writing anew not confirmed, or one that
/// cannot be written.
pub(crate) fn restore(
    project: &Path,
    rehearsal: Rehearsal,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    restore_asking(project, rehearsal, (asking, output), &atomos_tui::confirm)
}

/// [`restore`], the writing anew of a lost record of the keys taken out
/// confirmed as `ask` asks it.
///
/// # Errors
///
/// As [`restore`].
fn restore_asking(
    project: &Path,
    rehearsal: Rehearsal,
    (asking, output): (&Asking, &Output),
    ask: Ask<'_>,
) -> Result<(), Error> {
    let vault = super::beside(project);
    let (written, text) = as_found(&vault)?;
    let standing = written.standing(project, text.as_deref())?;
    if standing == Standing::InStep {
        said(output, &vault, (&standing, false), rehearsal.dry_run);
        return Ok(());
    }
    standing.restorable(project)?;
    // A lost record of the keys taken out is written anew only once its
    // name is typed at a terminal, as an acceptance writes it: refused
    // where nobody is there, rehearsed too, before anything is asked.
    let lost = written.lost();
    anyhow::ensure!(
        !lost || !asking.yes(),
        "--yes says nobody is there, and {}, which the word {} typed at a terminal alone \
         confirms, and nothing was restored -- run {} at a terminal, without --yes",
        restoring_anew(&vault),
        record_word(&vault),
        Settling::Restore.of(project)
    );
    if rehearsal.dry_run {
        // Refused where the run would be: the run asks for the passphrase
        // of the administrator's key (CLI-055); the rehearsal asks nothing.
        asking.ready(&super::opening_asks(project))?;
        said(output, &vault, (&standing, lost), true);
        return Ok(());
    }
    if lost {
        asked(
            (project, Settling::Restore, output, ask),
            &format!("{}.", restoring_anew(&vault)),
            &record_word(&vault),
            &format!(
                "{} is lost, and restoring writes it anew",
                taken_out_at(&vault).display()
            ),
        )?;
    }
    restored_as_asked(project, lost, (asking, output))
}

/// The restore of the vault beside the project whose file is `project`,
/// the passphrase asked as `asking` asks it, made under the vault's lock
/// from what the guard read, where the record of the keys taken out was
/// lost as `asked` says -- its writing anew confirmed where it was.
///
/// # Errors
///
/// A record lost under the lock and not where the restore asked -- its
/// writing anew not confirmed -- or as [`restore`].
fn restored_as_asked(
    project: &Path,
    asked: bool,
    (asking, output): (&Asking, &Output),
) -> Result<(), Error> {
    let vault = super::beside(project);
    super::asked_for_opening(project, asking)?;
    let route = output.route(format!("Restore {}", vault.display()));
    let opening = route.add(super::OPENING);
    let putting = route.add("Put back what the vault this computer wrote last holds");
    route.plan();
    let (mut guard, key) = route.run(opening, || {
        let key = super::administrator_key(asking)?;
        Ok::<_, Error>((Guard::taken(project)?, key))
    })?;
    // Again under the lock, from what the guard read: in step meanwhile,
    // nothing is put back, and that is said; a record lost since the
    // restore asked is written anew only as confirmed.
    let standing = guard.written.standing(project, guard.read.as_deref())?;
    let lost = guard.written.lost();
    anyhow::ensure!(
        asked || !lost,
        "{} was lost while it was asked, and restoring now writes it anew, which was not \
         confirmed: nothing was restored -- run {} again",
        taken_out_at(&vault).display(),
        Settling::Restore.of(project)
    );
    route.run(putting, || put_back(&mut guard, &standing, &key))?;
    said(output, &vault, (&standing, lost), false);
    Ok(())
}

/// What a restore of the vault at `vault` does to the record of the keys
/// taken out where it is lost, said.
fn restoring_anew(vault: &Path) -> String {
    format!(
        "{} is lost, and restoring writes it anew from the copies kept and the vault it puts \
         back: every other key a write here took out is forgotten, and a vault sealed to one \
         of them again is not found",
        taken_out_at(vault).display()
    )
}

/// `atomos vault accept`: the project's vault beside the project whose
/// file is `project` kept as it is -- or that there is none, where it was
/// taken away to start anew -- as the vault this computer wrote last, the
/// one it wrote last before kept as an older copy ([`Written::accepting`]):
/// the other way a vault not in step with it is settled, where it was put
/// back, or what it lacks deleted, on purpose. Opens nothing: it writes no
/// vault, and moves no copy to anyone it was not sealed to. Under
/// `--dry-run`, said, and nothing written.
///
/// Where it gives a key the vault back -- one a write here took out of it,
/// or where the record of those is lost, one the vault it wrote last is not
/// sealed to -- each is named with what the record knows, when and by whom
/// it was taken out, and given back only once the person at the terminal
/// typed its holder's name ([`Given::word`]): never by a habit of
/// confirming. Where the record is lost, its writing anew from the copies
/// kept -- every other key it kept forgotten -- is asked for first, by the
/// record's name typed ([`record_word`]), in step or not. Under `--yes`,
/// `yes`, or with no terminal, either is refused, naming the next step,
/// and nothing is written.
///
/// # Errors
///
/// A vault or a copy that cannot be read, a key given back not confirmed,
/// or copies that cannot be written.
pub(crate) fn accept(
    project: &Path,
    rehearsal: Rehearsal,
    yes: bool,
    output: &Output,
) -> Result<(), Error> {
    accept_asking(project, (rehearsal, yes), output, &atomos_tui::confirm)
}

/// [`accept`], each key given back confirmed as `ask` asks it.
///
/// # Errors
///
/// As [`accept`].
fn accept_asking(
    project: &Path,
    (rehearsal, yes): (Rehearsal, bool),
    output: &Output,
    ask: Ask<'_>,
) -> Result<(), Error> {
    let vault = super::beside(project);
    let (written, text) = as_found(&vault)?;
    let mut accepting = written.accepting(project, text.as_deref())?;
    if accepting.in_step {
        accepting.said(output, &vault, rehearsal.dry_run);
        return Ok(());
    }
    accepting.named(project)?;
    // Refused where its run would be, rehearsed too: before anything is
    // asked or written.
    if yes {
        accepting.unattended(project)?;
    }
    if rehearsal.dry_run {
        accepting.said(output, &vault, true);
        return Ok(());
    }
    // Asked before the lock is taken: a person may take their time.
    let confirmed = accepting.confirmed(project, output, ask)?;
    accepted_as_confirmed(project, &confirmed, output)
}

/// The acceptance of the vault beside the project whose file is `project`
/// made under its lock, from what the guard read, where what it does is
/// `confirmed`: a lost record of the keys taken out written anew, and
/// every key it gives the vault back, by their fingerprints.
///
/// # Errors
///
/// A lost record or a key given back that was not confirmed -- the vault
/// or its record changed since it was asked -- or as [`accept`].
fn accepted_as_confirmed(
    project: &Path,
    confirmed: &Confirmed,
    output: &Output,
) -> Result<(), Error> {
    let vault = super::beside(project);
    let mut guard = Guard::taken(project)?;
    let mut accepting = guard.written.accepting(project, guard.read.as_deref())?;
    anyhow::ensure!(
        accepting.lost.is_none() || confirmed.record,
        "{} was lost while it was asked, and accepting now writes it anew, which was not \
         confirmed: nothing was accepted -- run {} again",
        taken_out_at(&vault).display(),
        accept_of(project)
    );
    let unconfirmed: Vec<String> = accepting
        .given_back
        .iter()
        .filter(|given| !confirmed.keys.contains(&given.fingerprint))
        .map(|given| given.fingerprint.clone())
        .collect();
    anyhow::ensure!(
        unconfirmed.is_empty(),
        "{} changed while it was asked, and accepting it now gives the vault back to {}, which \
         was not confirmed: nothing was accepted -- run {} again",
        vault.display(),
        listed(&unconfirmed),
        accept_of(project)
    );
    accepting.named(project)?;
    guard.put_in_place(&accepting.replacements)?;
    accepting.said(output, &vault, false);
    Ok(())
}

/// What `standing` puts back into the vault at `vault` -- `rehearsed`,
/// would put back -- said as a summary, or that nothing is to be put back,
/// where it is in step.
fn said(output: &Output, vault: &Path, (standing, lost): (&Standing, bool), rehearsed: bool) {
    let in_step = *standing == Standing::InStep;
    let mut summary = Summary::new(match (in_step, rehearsed) {
        (true, _) => "Nothing to restore",
        (false, true) => "Vault would be restored",
        (false, false) => "Vault restored",
    });
    summary.row(["Vault", &vault.display().to_string()]);
    match standing {
        // A record of the keys taken out lost beside a vault in step is
        // refused before it is said ([`Standing::restorable`]).
        Standing::InStep | Standing::Unrecorded(_) => {
            summary.row([
                "Holds",
                "everything the vault this computer wrote last holds",
            ]);
        }
        Standing::Older { copy, apart, .. } => whole(&mut summary, copy, apart),
        Standing::Lacking { copy, apart } => {
            summary.row([
                "From",
                &format!("{}, what the vault lacks of it", copy.display()),
            ]);
            summary.row(["Comes back", &listed(&apart.only_there)]);
            summary.row(["Kept as the vault holds it", &listed(&apart.only_here)]);
            summary.row(["Kept, held otherwise there", &listed(&apart.otherwise)]);
        }
        Standing::Readmitted { keys, copy } => {
            // A vault sealed again to a key taken out here is put back whole,
            // as one put back to one written before is; none kept is refused
            // before it is said ([`Standing::restorable`]).
            if let Some((copy, apart)) = copy {
                whole(&mut summary, copy, apart);
            }
            summary.row(["Sealed no more to", &listed(keys)]);
        }
    }
    if lost && !in_step {
        summary.row([
            "Keys taken out here",
            "their record, which was lost, written anew with each key the copies kept and the \
             vault put back take out: each a vault this computer wrote before the last is \
             sealed to and the last is not, and each the vault put back is sealed to and the \
             one in its place is not",
        ]);
    }
    if !in_step && rehearsed {
        let passphrase = "the passphrase of your administrator key, which opens the copy and \
                          holds it to the project's file";
        summary.row([
            "Asked when it runs",
            &if lost {
                format!(
                    "the word {}, typed at a terminal, then {passphrase}",
                    record_word(vault)
                )
            } else {
                passphrase.to_owned()
            },
        ]);
    }
    output.summary(&summary);
}

/// What the newest copy at `copy`, put back whole in the place of a vault
/// that holds `apart` from it, brings back and takes again, said in
/// `summary`.
fn whole(summary: &mut Summary, copy: &Path, apart: &project::Apart) {
    summary.row([
        "From",
        &format!("{}, whole, as it was sealed", copy.display()),
    ]);
    let back: Vec<String> = apart
        .only_there
        .iter()
        .chain(&apart.otherwise)
        .cloned()
        .collect();
    summary.row(["Comes back", &listed(&back)]);
    summary.row(["Goes again", &listed(&apart.only_here)]);
}

/// The vault `guard` holds put back as `standing` says, opened with `key`:
/// the newest copy whole, or what the vault lacks of it put into it.
///
/// # Errors
///
/// Nothing to put back in the place of a vault sealed to a key taken out
/// ([`Standing::restorable`]), a copy that does not open, or is of another
/// project; one that cannot be written.
pub(super) fn put_back(
    guard: &mut Guard,
    standing: &Standing,
    key: &PrivateKey,
) -> Result<(), Error> {
    standing.restorable(guard.project())?;
    guard.acting(key)?;
    let Some((copy, newest)) = guard.written.newest() else {
        return Ok(());
    };
    if *standing == Standing::InStep {
        return Ok(());
    }
    let (copy, newest) = (copy.to_owned(), newest.to_owned());
    let project = guard.project().to_owned();
    let theirs = super::unsealed(&copy, &newest, key).with_context(|| {
        format!(
            "{} does not open with your administrator key, and nothing was put back: it is \
             another project's vault, or this one's sealed to administrators you are not among \
             now; where it is another project's, {} keeps the vault as it is and lets that copy \
             go",
            copy.display(),
            accept_of(&project)
        )
    })?;
    let foreign = |why: &str| {
        format!(
            "{} is another project's vault -- {why} -- and nothing was put back: {} keeps the \
             vault as it is and lets that copy go",
            copy.display(),
            accept_of(&project)
        )
    };
    let kept = theirs.anchor()?;
    let theirs = match super::held_to_now(&project, theirs) {
        Ok(theirs) => theirs,
        Err(refused) => {
            let now = super::anchor_now(&project)?;
            return Err(refused.context(if of_this_project(kept.as_ref(), &now) {
                format!(
                    "{} is this project's vault from after a change of its administrators, which \
                     the project's file was put back from, and nothing was put back: put back the \
                     project's file that admits whom the copy keeps, then restore again",
                    copy.display()
                )
            } else {
                foreign("another first administrator, or another recovery key")
            }));
        }
    };
    let ours = || {
        guard
            .read
            .is_some()
            .then(|| guard.opened_with(key))
            .transpose()
    };
    anyhow::ensure!(
        of_its_register(&project, &copy, &theirs, ours)?,
        foreign("the seed of another register than this project's")
    );
    if let Standing::Lacking { apart, .. } = standing {
        let mut ours = guard.opened_with(key)?;
        for name in &apart.only_there {
            if name.contains('/') {
                let compartment = Compartment::named(name)?;
                ours.keep(&compartment, &theirs.compartment(&compartment)?)?;
            } else {
                ours.put_from(&theirs, name)?;
            }
        }
        guard.write_back(&ours)
    } else {
        guard.put_back(&newest)
    }
}

/// Whether `theirs`, the copy at `copy` opened, is a vault of the project
/// whose file is `project` by the project's own identity, the seed of its
/// register ([`crate::register::SEED`]): the one the register beside the
/// project is kept with, or where none is kept there, the one the
/// project's vault keeps, opened by `ours` -- none where it is not there.
/// A copy that keeps no seed is held to its anchor alone, as a project that
/// keeps no register yet has no identity of its own but its anchor; one
/// whose seed neither the register nor the vault keeps is another's.
///
/// # Errors
///
/// A seed that does not open or is no seed, a project's file that does not
/// read, a register's verifier that cannot be read, or `ours`'s.
pub(super) fn of_its_register(
    project: &Path,
    copy: &Path,
    theirs: &project::Vault,
    ours: impl FnOnce() -> Result<Option<project::Vault>, Error>,
) -> Result<bool, Error> {
    use crate::register::SEED;

    if !theirs.holds(SEED) {
        return Ok(true);
    }
    let seed = crate::register::seed_of(theirs, SEED, copy)?;
    if let Some(kept) = crate::register::keeps_the_register_of(project, &seed)? {
        return Ok(kept);
    }
    match ours()?.filter(|ours| ours.holds(SEED)) {
        Some(ours) => {
            let own = crate::register::seed_of(&ours, SEED, &super::beside(project))?;
            Ok(atomos_cryptography::secret::equal(
                seed.expose_secret(),
                own.expose_secret(),
            ))
        }
        None => Ok(false),
    }
}

/// Whether `kept`, the anchor of a copy, is one this project's vault could
/// have kept, as `now`, the project's file, says it: the same first
/// administrator -- or owners the file names every one of, the first
/// administrator removed since and the file put back from before it, as a
/// revert of the removal puts it back -- and the same recovery key where
/// both name one of the same generation -- one replaced since is another
/// key of the same project.
///
/// Another project founded by one of this project's owners, whose owners
/// are all this project's too, is taken for this one: the safe side to
/// err on, as the refusal then says to put the project's file back, where
/// one of another project's says to accept, letting the copy go.
pub(super) fn of_this_project(kept: Option<&project::Anchor>, now: &project::Anchor) -> bool {
    kept.is_some_and(|kept| {
        let founded = kept.founder == now.founder
            || (!kept.administrators.is_empty()
                && kept.administrators.is_subset(&now.administrators));
        founded
            && match (&kept.recovery, &now.recovery) {
                (Some((kept_key, kept_at)), Some((now_key, now_at))) => {
                    kept_key == now_key || kept_at != now_at
                }
                _ => true,
            }
    })
}

#[cfg(test)]
mod tests;
