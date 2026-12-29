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
//! vault was sealed to and is no more, with who held it
//! (`<keys>/<vault's file>.taken-out`; putbackremoved, realuse-r35-2). That
//! record never rotates with the copies -- every build writes the vault --
//! and a key leaves it only where a write here seals the vault to that key
//! again, or `atomos vault accept` gives it the vault back.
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
use atomos_vault::administrator::PrivateKey;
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
/// fingerprint, as the vault names its recipients, and who held it -- an
/// administrator's name, or the recovery key -- as the project's file said
/// when it was taken out; left empty where the file named nobody for it.
const TAKEN_OUT_FORM: atomos_tsv::Form<2> =
    atomos_tsv::Form::new(["fingerprint", "holder"]).with_optional(&["holder"]);

/// What the file of the keys taken out ([`TakenOut`]) begins with: its
/// prose, which a reader of a table passes over.
const TAKEN_OUT_PROSE: &str = "# The keys a write on this computer took out of the project's \
                             vault: a vault sealed to one again is refused as put back.\n";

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
/// the recovery key replaced -- each by its fingerprint, in the clear:
/// kept in `<keys>/<vault's file>.taken-out` and written in the same write as
/// the vault and its copies. It never rotates with the copies: a key
/// leaves it only where a write here seals the vault to it again -- an
/// admission of the same key -- or `atomos vault accept` keeps a vault
/// sealed to it. A vault sealed to one of them is one put back, or one the
/// key was admitted to again on another computer, which this computer
/// cannot tell apart ([`Standing::Readmitted`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct TakenOut {
    /// Where it is kept.
    path: PathBuf,
    /// What its file holds; none where it is not there.
    text: Option<String>,
}

impl TakenOut {
    /// Each key taken out, by its fingerprint, with its holder: empty where
    /// the project's file named nobody for it.
    ///
    /// # Errors
    ///
    /// A line that is no row of its table.
    fn keys(&self) -> Result<BTreeMap<String, String>, Error> {
        let Some(text) = &self.text else {
            return Ok(BTreeMap::new());
        };
        TAKEN_OUT_FORM
            .rows(text)
            .map(|row| {
                let [fingerprint, holder] = row?.values;
                Ok((fingerprint.to_owned(), holder.to_owned()))
            })
            .collect::<Result<_, atomos_tsv::Refused>>()
            .with_context(|| {
                format!(
                    "reading {}, the keys this computer took out of the project's vault, which \
                     atomos alone writes: it was changed by hand or damaged, and nothing is \
                     written until the keys directory is put back from its backup -- taking the \
                     file away gives up every key it keeps",
                    self.path.display()
                )
            })
    }

    /// The file that holds `keys`, where it changes: none where no key is
    /// left.
    ///
    /// # Errors
    ///
    /// A holder's name that is no column of a table.
    fn changed_to(&self, keys: &BTreeMap<String, String>) -> Result<Option<Replacement>, Error> {
        let after = if keys.is_empty() {
            None
        } else {
            let mut text = TAKEN_OUT_PROSE.to_owned();
            for (fingerprint, holder) in keys {
                text.push_str(&TAKEN_OUT_FORM.write([fingerprint, holder])?);
                text.push('\n');
            }
            Some(text)
        };
        Ok((after != self.text).then(|| Replacement {
            path: self.path.clone(),
            before: self.text.clone(),
            after,
            mode: PRIVATE,
        }))
    }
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
        let path = taken_out_at(vault);
        let taken_out = TakenOut {
            text: read_if_there(&path)?,
            path,
        };
        Ok(Self {
            paths,
            texts,
            taken_out,
        })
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
    /// its holder as `holders` names them -- read only where a key is taken
    /// out -- and every key `text` is sealed to and `before` is not, an
    /// admission written here, no longer. Where the vault is made anew, none
    /// was there when its lock was taken: the copies of a vault that is no
    /// more are none of this one's. No copy where `text` is the newest
    /// already.
    ///
    /// # Errors
    ///
    /// `text` or `before` that does not read as a project's vault, the
    /// keys taken out that do not read, or `holders`'s error.
    pub(crate) fn keeping(
        &self,
        text: &str,
        before: Option<&str>,
        holders: impl FnOnce() -> Result<BTreeMap<String, String>, Error>,
    ) -> Result<Vec<Replacement>, Error> {
        let recipients = recipients_of(Some(text)).context("reading the vault written")?;
        let was = recipients_of(before).context("reading the vault it is written over")?;
        let mut taken = self.taken_out.keys()?;
        let out_now: Vec<&String> = was.difference(&recipients).collect();
        if !out_now.is_empty() {
            let holders = holders()?;
            for fingerprint in out_now {
                // A holder the file names no more -- a vault put back alone,
                // taken out again by a restore -- keeps the name it had.
                let kept = taken.entry(fingerprint.clone()).or_default();
                if let Some(holder) = holders.get(fingerprint) {
                    holder.clone_into(kept);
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
    ///
    /// # Errors
    ///
    /// A vault that does not read as a project's vault, or keys taken out
    /// that do not read.
    pub(crate) fn accepting(
        &self,
        project: &Path,
        vault: Option<&str>,
    ) -> Result<Accepting, Error> {
        let path = super::beside(project);
        let recipients =
            recipients_of(vault).with_context(|| format!("reading {}", path.display()))?;
        let mut taken = self.taken_out.keys()?;
        let given_back: Vec<String> = recipients
            .iter()
            .filter_map(|fingerprint| {
                let holder = taken.remove(fingerprint)?;
                Some(key_said(fingerprint, &holder))
            })
            .collect();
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
        })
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
    /// is [`Standing::Readmitted`], whatever the copies say.
    ///
    /// # Errors
    ///
    /// The vault, or the newest copy, that does not read as a project's
    /// vault -- the copy said with the way out: the vault accepted as it
    /// is -- or keys taken out that do not read.
    pub(crate) fn standing(&self, project: &Path, vault: Option<&str>) -> Result<Standing, Error> {
        let path = super::beside(project);
        let taken = self.taken_out.keys()?;
        if let Some(text) = vault.filter(|_| !taken.is_empty()) {
            let sealed =
                project::read(text).with_context(|| format!("reading {}", path.display()))?;
            let keys: Vec<String> = sealed
                .recipients()
                .filter_map(|fingerprint| {
                    let holder = taken.get(fingerprint)?;
                    Some(key_said(fingerprint, holder))
                })
                .collect();
            if !keys.is_empty() {
                return self.readmitted(keys, &sealed);
            }
        }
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
}

impl Standing {
    /// Refused as [`Standing::held`] says where `atomos vault restore` has
    /// nothing to put back in the vault's place: one sealed again to a key
    /// taken out here, where this computer keeps no vault it wrote.
    ///
    /// # Errors
    ///
    /// As said.
    fn restorable(&self, project: &Path) -> Result<(), Error> {
        match self {
            Self::Readmitted { copy: None, .. } => self.held(project),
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
            Self::Readmitted { keys, copy } => {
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
                    "where {} admitted again on purpose, {accept} gives {} the vault back",
                    if keys.len() == 1 {
                        "it was"
                    } else {
                        "they were"
                    },
                    if keys.len() == 1 { "it" } else { "them" }
                );
                match copy {
                    Some((copy, _)) => anyhow::bail!(
                        "{given} and {restore} puts the vault this computer wrote last, which {} \
                         keeps, back in its place (`--dry-run` says what comes back), or, \
                         {give_back}, {older}",
                        copy.display()
                    ),
                    None => anyhow::bail!(
                        "{given} and this computer keeps no vault it wrote to put back in its \
                         place: {give_back}"
                    ),
                }
            }
        }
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
    /// Each key taken out here that the vault is sealed to, said with its
    /// holder: given the vault back.
    pub(super) given_back: Vec<String>,
}

impl Accepting {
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
                summary.row(["Given the vault back", &listed(&self.given_back)]);
            }
        }
        output.summary(&summary);
    }
}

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
/// # Errors
///
/// A vault or a copy that cannot be read or opened, a copy of another
/// project's, or one that cannot be written.
pub(crate) fn restore(
    project: &Path,
    rehearsal: Rehearsal,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let vault = super::beside(project);
    let (written, text) = as_found(&vault)?;
    let standing = written.standing(project, text.as_deref())?;
    if standing == Standing::InStep {
        said(output, &vault, &standing, rehearsal.dry_run);
        return Ok(());
    }
    standing.restorable(project)?;
    if rehearsal.dry_run {
        // Refused where the run would be: the run asks for the passphrase
        // of the administrator's key (CLI-055); the rehearsal asks nothing.
        asking.ready(&super::opening_asks(project))?;
        said(output, &vault, &standing, true);
        return Ok(());
    }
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
    // nothing is put back, and that is said.
    let standing = guard.written.standing(project, guard.read.as_deref())?;
    route.run(putting, || put_back(&mut guard, &standing, &key, output))?;
    said(output, &vault, &standing, false);
    Ok(())
}

/// `atomos vault accept`: the project's vault beside the project whose
/// file is `project` kept as it is -- or that there is none, where it was
/// taken away to start anew -- as the vault this computer wrote last, the
/// one it wrote last before kept as an older copy ([`Written::accepting`]):
/// the other way a vault not in step with it is settled, where it was put
/// back, or what it lacks deleted, on purpose. Opens nothing and asks
/// nothing: it writes no vault, and moves no copy to anyone it was not
/// sealed to. Under `--dry-run`, said, and nothing written.
///
/// # Errors
///
/// A vault or a copy that cannot be read, or copies that cannot be
/// written.
pub(crate) fn accept(project: &Path, rehearsal: Rehearsal, output: &Output) -> Result<(), Error> {
    let vault = super::beside(project);
    let (written, text) = as_found(&vault)?;
    let accepting = written.accepting(project, text.as_deref())?;
    if accepting.in_step || rehearsal.dry_run {
        accepting.said(output, &vault, rehearsal.dry_run);
        return Ok(());
    }
    // Again under the lock, from what the guard read.
    let mut guard = Guard::taken(project)?;
    let accepting = guard.written.accepting(project, guard.read.as_deref())?;
    guard.put_in_place(&accepting.replacements, output)?;
    accepting.said(output, &vault, false);
    Ok(())
}

/// What `standing` puts back into the vault at `vault` -- `rehearsed`,
/// would put back -- said as a summary, or that nothing is to be put back,
/// where it is in step.
fn said(output: &Output, vault: &Path, standing: &Standing, rehearsed: bool) {
    let in_step = *standing == Standing::InStep;
    let mut summary = Summary::new(match (in_step, rehearsed) {
        (true, _) => "Nothing to restore",
        (false, true) => "Vault would be restored",
        (false, false) => "Vault restored",
    });
    summary.row(["Vault", &vault.display().to_string()]);
    match standing {
        Standing::InStep => {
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
    if !in_step && rehearsed {
        summary.row([
            "Asked when it runs",
            "the passphrase of your administrator key, which opens the copy and holds it to the \
             project's file",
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
    output: &Output,
) -> Result<(), Error> {
    standing.restorable(guard.project())?;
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
            // A vault sealed again to a key taken out here was put back, and
            // the project's file with it where a revert put back both: the
            // copy is the one this computer wrote after the removal, whose
            // first administrator the removal may have changed.
            let this_project = matches!(standing, Standing::Readmitted { .. })
                || of_this_project(kept.as_ref(), &now);
            return Err(refused.context(if this_project {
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
        guard.write_back(&ours, output)
    } else {
        guard.put_back(&newest, output)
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
/// administrator, and the same recovery key where both name one of the
/// same generation -- one replaced since is another key of the same
/// project.
pub(super) fn of_this_project(kept: Option<&project::Anchor>, now: &project::Anchor) -> bool {
    kept.is_some_and(|kept| {
        kept.founder == now.founder
            && match (&kept.recovery, &now.recovery) {
                (Some((kept_key, kept_at)), Some((now_key, now_at))) => {
                    kept_key == now_key || kept_at != now_at
                }
                _ => true,
            }
    })
}

/// The vaults this computer wrote last, kept beside the machines'
/// witnesses, and the project's vault held to the newest of them
/// (realuse-r21-1, the coordinator's ruling of 2026-12-31).
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::project;

    use super::super::tests::{
        a_project_s_file, a_project_s_vault, another_computer, as_read, identity_of, secret,
        the_project_s, wanted,
    };
    use super::super::{
        Asking, Guard, Kept, MACHINE_VAULT_KEPT, anchor_now, beside, of_the_machine,
        witnessed_as_kept,
    };
    use super::{KEPT, Standing, Written, accept, held_to_written, judged, put_back, restore};
    use crate::command_line::arguments::Rehearsal;

    /// Where the `at`th copy of the vault beside `project` is kept.
    fn copy(project: &Path, at: usize) -> PathBuf {
        project
            .with_extension("keys")
            .join(format!("atomos.project.vault.{at}"))
    }

    /// The copies kept beside `project`'s vault, newest first.
    fn copies(project: &Path) -> Vec<String> {
        (1..=KEPT)
            .filter_map(|at| std::fs::read_to_string(copy(project, at)).ok())
            .collect()
    }

    /// The vault beside `project`, as its file holds it.
    fn vault_of(project: &Path) -> String {
        std::fs::read_to_string(beside(project)).expect("the vault")
    }

    /// `name` put into the vault beside `project` as `value`, through its
    /// guard, opened with `key`.
    fn put(project: &Path, key: &PrivateKey, name: &str, value: &str) -> Result<(), String> {
        let mut guard = Guard::taken(project).expect("taken");
        let mut vault = guard.opened_with(key).expect("it opens");
        vault.put(name, &secret(value)).expect("put");
        guard
            .write(&vault, &atomos_output::Output::kept(false).0)
            .map_err(|refused| atomos_error::said(refused.as_ref()))
    }

    /// What `held_to_written` says of the vault beside `project`: `None`
    /// where it is in step.
    fn held(project: &Path) -> Option<String> {
        held_to_written(project)
            .err()
            .map(|refused| atomos_error::said(refused.as_ref()))
    }

    /// `atomos vault restore` of `project`, rehearsed where `dry_run` says,
    /// asking `asking`.
    fn restored(project: &Path, dry_run: bool, asking: &Asking) -> Result<(), String> {
        restore(
            project,
            Rehearsal { dry_run },
            asking,
            &atomos_output::Output::kept(false).0,
        )
        .map_err(|refused| atomos_error::said(refused.as_ref()))
    }

    /// The restore's command, as a refusal names it for `project`.
    fn restore_of(project: &Path) -> String {
        format!("`atomos vault restore -p {}`", project.display())
    }

    /// The other way out a refusal names for `project`: the vault kept as
    /// it is, by `atomos vault accept`.
    fn accept_of(project: &Path) -> String {
        format!("`atomos vault accept -p {}`", project.display())
    }

    /// The other way out a refusal names for `project`, `kept` what is kept
    /// as it is.
    fn kept_as_it_is(project: &Path, kept: &str) -> String {
        format!(
            "{} keeps {kept}, the last one kept as an older copy",
            accept_of(project)
        )
    }

    /// Who holds the keys taken out, where a write takes none out: asked of
    /// nobody.
    fn nobody() -> Result<BTreeMap<String, String>, anyhow::Error> {
        panic!("who held a key is read only where a write takes a key out")
    }

    /// `atomos vault accept` of `project`, rehearsed where `dry_run` says.
    fn accepted(project: &Path, dry_run: bool) -> Result<(), String> {
        accept(
            project,
            Rehearsal { dry_run },
            &atomos_output::Output::kept(false).0,
        )
        .map_err(|refused| atomos_error::said(refused.as_ref()))
    }

    /// Verifies: REQ-VAULT-359, the brief's "the last three, no more".
    /// Technique: state transition over four writes, and the same text again.
    /// Oracle: the texts written, byte for byte, newest first; the vault's
    /// mode.
    #[test]
    fn every_write_keeps_its_vault_as_the_newest_of_the_last_three() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_at, project, _theirs, key) = a_project_s_vault();
        assert_eq!(copies(&project), [vault_of(&project)]);
        let mut written = vec![vault_of(&project)];
        for (name, value) in [("a", "1"), ("b", "2"), ("c", "3")] {
            put(&project, &key, name, value).expect("written");
            written.insert(0, vault_of(&project));
        }
        assert_eq!(copies(&project), written[..KEPT]);
        assert!(std::fs::symlink_metadata(copy(&project, KEPT + 1)).is_err());
        for at in 1..=KEPT {
            let mode = std::fs::metadata(copy(&project, at))
                .expect("a copy")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "its owner's alone");
        }
        // The newest written again changes no copy, and takes no key out.
        let kept = Written::read(&beside(&project)).expect("read");
        assert_eq!(
            kept.keeping(&written[0], Some(&written[0]), nobody)
                .expect("kept"),
            Vec::<atomos_yaml_edit::Replacement>::new()
        );
        assert_eq!(held(&project), None, "in step");
    }

    /// Verifies: REQ-VAULT-359, the brief's "the copy opens with nothing the
    /// project's vault does not need too". Technique: state transition -- a
    /// second administrator admitted, then the first removed, the vault sealed
    /// anew under a new key. Oracle: each copy's recipients, in the clear.
    #[test]
    fn a_copy_sealed_to_a_key_the_vault_no_longer_is_sealed_to_is_not_carried_on() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        let other = PrivateKey::generate().expect("a key");
        let mut guard = Guard::taken(&project).expect("taken");
        let mut vault = guard.opened_with(&key).expect("it opens");
        vault
            .admit(&other.public().expect("public"))
            .expect("admitted");
        guard
            .write(&vault, &atomos_output::Output::kept(false).0)
            .expect("written");
        assert_eq!(copies(&project).len(), 2);
        let rekeyed = vault
            .rekeyed(&[other.public().expect("public")])
            .expect("sealed anew without the first");
        guard
            .write(&rekeyed, &atomos_output::Output::kept(false).0)
            .expect("written");
        let kept = copies(&project);
        assert_eq!(kept, [vault_of(&project)], "no copy the first opens");
        let recipients: Vec<String> = project::read(&kept[0])
            .expect("read")
            .recipients()
            .map(str::to_owned)
            .collect();
        assert_eq!(recipients, [other.public().expect("public").fingerprint()]);
        // A copy that does not read as a vault is carried on by nothing.
        std::fs::write(copy(&project, 2), "not a vault\n").expect("laid");
        let mut vault = guard.opened_unanchored(&other).expect("it opens");
        vault.put("d", &secret("4")).expect("put");
        let written = Written::read(&beside(&project)).expect("read");
        let text = guard.prepared(&vault).expect("sealed").text().to_owned();
        let keeping = written
            .keeping(&text, Some(&vault_of(&project)), nobody)
            .expect("kept");
        assert_eq!(
            keeping
                .iter()
                .map(|replacement| (replacement.path.clone(), replacement.after.is_some()))
                .collect::<Vec<_>>(),
            [(copy(&project, 1), true), (copy(&project, 2), true)],
            "the newest moved back, the one that is no vault let go"
        );
    }

    /// Verifies: REQ-VAULT-359, realuse-r21's story 7 within the guard.
    /// Technique: state transition -- the first build, the vault put back to
    /// the one before it, refused before and under the lock, restored whole.
    /// Oracle: the vault the build wrote, byte for byte, and the machine's
    /// vault's identity.
    #[test]
    fn a_vault_put_back_to_one_written_before_is_refused_and_restored_whole() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let before = vault_of(&project);
        let first = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["tsig"]),
            &atomos_output::Output::kept(false).0,
        )
        .expect("made");
        let built = vault_of(&project);
        assert_eq!(copies(&project), [built.clone(), before.clone()]);
        std::fs::write(beside(&project), &before).expect("put back");
        let said = held(&project).expect("refused");
        assert_eq!(
            said,
            format!(
                "{} is a vault this computer wrote before the last one, which {} keeps: it was \
                 put back, and {} puts the last one back in its place (`--dry-run` says what \
                 comes back), or, where it was put back on purpose, {}",
                beside(&project).display(),
                copy(&project, 1).display(),
                restore_of(&project),
                kept_as_it_is(&project, "it as it is")
            )
        );
        // Under the lock, every write: nothing written.
        let late = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["tsig"]),
            &atomos_output::Output::kept(false).0,
        )
        .map(|_| ())
        .expect_err("refused");
        assert_eq!(
            atomos_error::said(late.as_ref()),
            format!("nothing is written: {said}")
        );
        let why = put(&project, &key, "wifi", "x").expect_err("refused");
        assert!(why.starts_with("nothing is written: "), "{why}");
        assert_eq!(vault_of(&project), before);
        // Rehearsed: nothing asked -- nobody is there and no key held --
        // nothing written.
        restored(&project, true, &Asking::new(true)).expect("rehearsed");
        assert_eq!(vault_of(&project), before);
        restored(&project, false, &theirs).expect("restored");
        assert_eq!(vault_of(&project), built, "as it was sealed");
        assert_eq!(copies(&project), [built.clone(), before]);
        let kept = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["tsig"]),
            &atomos_output::Output::kept(false).0,
        )
        .expect("kept");
        assert_eq!(kept.kept, Kept::Unchanged);
        assert_eq!(identity_of(&kept), identity_of(&first));
        // In step: nothing to restore, nothing asked.
        restored(&project, false, &Asking::new(true)).expect("nothing to restore");
    }

    /// Verifies: REQ-VAULT-359, the brief's "where both sides hold something
    /// the other lacks, it lists both and never merges silently". Technique:
    /// state transition -- the machine built here, an entry set on another
    /// computer whose vault never held the compartment, that vault brought
    /// here. Oracle: both named; after the restore, both kept, each as its side
    /// held it.
    #[test]
    fn a_vault_written_apart_is_said_with_both_sides_and_given_what_it_lacks() {
        let (_here, project, theirs, key) = a_project_s_vault();
        let (_there, elsewhere) = another_computer(&project);
        let first = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["tsig"]),
            &atomos_output::Output::kept(false).0,
        )
        .expect("made");
        put(&elsewhere, &key, "wifi", "set there").expect("written there");
        let brought = vault_of(&elsewhere);
        std::fs::write(beside(&project), &brought).expect("brought here");
        let said = held(&project).expect("refused");
        assert_eq!(
            said,
            format!(
                "{} lacks machines/gw, which the vault this computer wrote last holds ({}), and \
                 holds wifi, which that one lacks: the two were written apart, and nothing is \
                 merged until {} puts back what it lacks and keeps what it holds (`--dry-run` \
                 says both), or, where what it lacks was deleted on purpose, {}",
                beside(&project).display(),
                copy(&project, 1).display(),
                restore_of(&project),
                kept_as_it_is(&project, "it as it is")
            )
        );
        restored(&project, true, &Asking::new(true)).expect("rehearsed");
        assert_eq!(vault_of(&project), brought, "nothing merged");
        restored(&project, false, &theirs).expect("restored");
        let both = the_project_s(&project, &key);
        assert_eq!(
            both.get("wifi").expect("its own").expose_secret(),
            b"set there"
        );
        assert_eq!(held(&project), None);
        assert_eq!(copies(&project)[0], vault_of(&project));
        let kept = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["tsig"]),
            &atomos_output::Output::kept(false).0,
        )
        .expect("kept");
        assert_eq!(kept.kept, Kept::Unchanged);
        assert_eq!(identity_of(&kept), identity_of(&first));
    }

    /// Technique: state transition -- the vault put back past the last
    /// three writes. Oracle: what it lacks, named, put back into it, each
    /// entry as it was set, and what atomos made said so again.
    #[test]
    fn a_vault_put_back_past_the_last_three_is_given_what_it_lacks() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let before = vault_of(&project);
        of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["tsig"]),
            &atomos_output::Output::kept(false).0,
        )
        .expect("made");
        let mut guard = Guard::taken(&project).expect("taken");
        let mut vault = guard.opened_with(&key).expect("it opens");
        vault
            .put_generated("receiver_gw", &secret("made"))
            .expect("made");
        guard
            .write(&vault, &atomos_output::Output::kept(false).0)
            .expect("written");
        drop(guard);
        put(&project, &key, "wifi", "x").expect("written");
        assert!(!copies(&project).contains(&before));
        std::fs::write(beside(&project), &before).expect("put back");
        assert_eq!(
            held(&project).expect("refused"),
            format!(
                "{} lacks machines/gw, receiver_gw and wifi, which the vault this computer wrote \
                 last holds ({}): it was put back to one before, or what it lacks was deleted on \
                 another computer, and {} puts it back into it (`--dry-run` says what comes \
                 back), or, where it was deleted on purpose, {}",
                beside(&project).display(),
                copy(&project, 1).display(),
                restore_of(&project),
                kept_as_it_is(&project, "it as it is")
            )
        );
        restored(&project, false, &theirs).expect("restored");
        let back = the_project_s(&project, &key);
        assert_eq!(back.get("wifi").expect("back").expose_secret(), b"x");
        assert!(back.is_generated("receiver_gw") && !back.is_generated("wifi"));
        assert_eq!(held(&project), None);
    }

    /// A vault of a project of its own, sealed to `key`, anchored to
    /// `anchor` and holding `theirs`, and where `seed` says, a register's
    /// seed, that byte throughout: its text, as its guard wrote it.
    fn another_project_s(key: &PrivateKey, anchor: &project::Anchor, seed: Option<u8>) -> String {
        let elsewhere = tempfile::tempdir().expect("a directory");
        let there = elsewhere.path().join("atomos.project.yaml");
        a_project_s_file(&there);
        let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        made.anchored(anchor).expect("anchored");
        made.put("theirs", &secret("x")).expect("put");
        if let Some(byte) = seed {
            made.put_generated(
                crate::register::SEED,
                &atomos_secret::Buffer::from(&[byte; atomos_secret::KEY][..]),
            )
            .expect("put");
        }
        Guard::taken(&there)
            .expect("taken")
            .write_anew(&made, &atomos_output::Output::kept(false).0)
            .expect("written");
        vault_of(&there)
    }

    /// Verifies: REQ-VAULT-359, the brief's "a foreign project's copy is
    /// refused". Technique: fault injection -- another project's vault, sealed
    /// to the same administrator's key, laid as the newest copy. Oracle: its
    /// anchor (another recovery key) differs from the project's file; nothing
    /// is put back.
    #[test]
    fn a_copy_of_another_project_s_vault_is_refused_and_nothing_is_put_back() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let mut anchor = anchor_now(&project).expect("an anchor");
        anchor.founder = Some("SHA256:another-project-s-first-administrator".to_owned());
        let foreign = another_project_s(&key, &anchor, None);
        std::fs::write(copy(&project, 1), &foreign).expect("laid as the newest");
        let vault = vault_of(&project);
        assert!(held(&project).expect("refused").contains("lacks theirs"));
        let why = restored(&project, false, &theirs).expect_err("refused");
        assert!(
            why.contains(&format!(
                "{} is another project's vault -- another first administrator, or another \
                 recovery key -- and nothing was put back: {} keeps the vault as it is and lets \
                 that copy go",
                copy(&project, 1).display(),
                accept_of(&project)
            )) && why.contains("the first administrator"),
            "{why}"
        );
        assert_eq!(vault_of(&project), vault);
        // One no key of this project's opens: refused alike.
        let stranger = PrivateKey::generate().expect("a key");
        let sealed_to_another =
            another_project_s(&stranger, &anchor_now(&project).expect("an anchor"), None);
        std::fs::write(copy(&project, 1), &sealed_to_another).expect("laid");
        std::fs::write(copy(&project, 2), &foreign).expect("laid");
        let mut guard = Guard::taken(&project).expect("taken");
        let refused = put_back(
            &mut guard,
            &Standing::Older {
                copy: copy(&project, 1),
                apart: project::Apart::default(),
                there: true,
            },
            &key,
            &atomos_output::Output::kept(false).0,
        )
        .expect_err("refused");
        let why = atomos_error::said(refused.as_ref());
        assert!(
            why.contains(&format!(
                "{} does not open with your administrator key, and nothing was put back: it is \
                 another project's vault, or this one's sealed to administrators you are not \
                 among now; where it is another project's, {} keeps the vault as it is and lets \
                 that copy go",
                copy(&project, 1).display(),
                accept_of(&project)
            )),
            "{why}"
        );
        assert_eq!(vault_of(&project), vault);
    }

    /// Technique: partition of the anchor -- this project's first
    /// administrator, an administrator the project's file no longer admits
    /// (a folder put back after `atomos admin add`), and another recovery
    /// key of the same generation or a later one. Oracle: the refusal names
    /// the project's file to put back, never the copy to take away.
    #[test]
    fn a_copy_from_after_a_change_of_administrators_asks_for_the_project_s_file() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let mut anchor = anchor_now(&project).expect("an anchor");
        anchor
            .administrators
            .insert("SHA256:admitted-before-the-put-back".to_owned());
        std::fs::write(copy(&project, 1), another_project_s(&key, &anchor, None)).expect("laid");
        let vault = vault_of(&project);
        let why = restored(&project, false, &theirs).expect_err("refused");
        assert!(
            why.contains(&format!(
                "{} is this project's vault from after a change of its administrators, which \
                 the project's file was put back from, and nothing was put back: put back the \
                 project's file that admits whom the copy keeps, then restore again",
                copy(&project, 1).display()
            )) && why.contains("SHA256:admitted-before-the-put-back"),
            "{why}"
        );
        assert_eq!(vault_of(&project), vault);
        let now = anchor_now(&project).expect("an anchor");
        let recovered = |key: &str, at: usize| project::Anchor {
            recovery: Some((key.to_owned(), at)),
            ..now.clone()
        };
        for (kept, said, same) in [
            (recovered("SHA256:r1", 1), recovered("SHA256:r1", 1), true),
            (recovered("SHA256:r1", 1), recovered("SHA256:r2", 2), true),
            (recovered("SHA256:r1", 1), recovered("SHA256:r2", 1), false),
            (recovered("SHA256:r1", 1), now.clone(), true),
        ] {
            assert_eq!(
                super::of_this_project(Some(&kept), &said),
                same,
                "{kept:?} against {said:?}"
            );
        }
        assert!(!super::of_this_project(None, &now));
    }

    /// The seed of a register, `byte` throughout, put into the vault beside
    /// `project` through its guard, opened with `key`.
    fn seeded(project: &Path, key: &PrivateKey, byte: u8) {
        let mut guard = Guard::taken(project).expect("taken");
        let mut vault = guard.opened_with(key).expect("it opens");
        vault
            .put_generated(
                crate::register::SEED,
                &atomos_secret::Buffer::from(&[byte; atomos_secret::KEY][..]),
            )
            .expect("put");
        guard
            .write(&vault, &atomos_output::Output::kept(false).0)
            .expect("written");
    }

    /// The register beside `project` kept with the seed `byte` throughout:
    /// the verifier of its checkpoint key in its directory.
    fn registered(project: &Path, byte: u8) {
        let seed = atomos_secret::Key::new(Box::new([byte; atomos_secret::KEY]));
        let signer = atomos_ledger::key::Composite::new(
            &atomos_register::checkpoint::origin("office"),
            &seed,
        )
        .expect("a key");
        let verifier = atomos_ledger::key::Verifier::of(&signer)
            .expect("its verifier")
            .write();
        let root = crate::register::directory(project);
        std::fs::create_dir_all(&root).expect("its directory");
        std::fs::write(
            root.join(crate::register::VERIFIER),
            format!("{verifier}\n"),
        )
        .expect("kept");
    }

    /// Verifies: REQ-VAULT-359, the brief's "a foreign project's copy is
    /// refused", by the project's own identity (the coordinator's ruling of
    /// 2026-12-31 on the block's review). Technique: fault injection -- two
    /// projects of one first administrator, neither with a recovery key, so
    /// that their anchors are alike; the other's vault laid as the newest
    /// copy, the register's seed held by the register beside the project, by
    /// the vault alone, or by neither. Oracle: refused naming another
    /// register, nothing put back; the copy of this project's own register
    /// put back.
    #[test]
    fn a_copy_of_a_project_of_the_same_founder_is_refused_by_its_register_s_seed() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let alike = anchor_now(&project).expect("an anchor");
        assert_eq!(alike.recovery, None, "no recovery key");
        let refused = |project: &Path| {
            let vault = vault_of(project);
            let why = restored(project, false, &theirs).expect_err("refused");
            assert!(
                why.contains(&format!(
                    "{} is another project's vault -- the seed of another register than this \
                     project's -- and nothing was put back: {} keeps the vault as it is and lets \
                     that copy go",
                    copy(project, 1).display(),
                    accept_of(project)
                )),
                "{why}"
            );
            assert_eq!(vault_of(project), vault, "nothing put back");
        };
        // The register beside the project kept with a seed of its own.
        seeded(&project, &key, 1);
        registered(&project, 1);
        std::fs::write(copy(&project, 1), another_project_s(&key, &alike, Some(2))).expect("laid");
        refused(&project);
        // No register beside it: the seed its vault keeps.
        std::fs::remove_dir_all(crate::register::directory(&project)).expect("taken");
        refused(&project);
        // The same seed, the copy this project's own: put back.
        std::fs::write(copy(&project, 1), another_project_s(&key, &alike, Some(1))).expect("laid");
        restored(&project, false, &theirs).expect("restored");
        assert!(the_project_s(&project, &key).holds("theirs"));

        // A vault that keeps no seed, of a project that keeps no register:
        // a copy that keeps one is another's.
        let (_there, fresh, theirs, key) = a_project_s_vault();
        std::fs::write(copy(&fresh, 1), another_project_s(&key, &alike, Some(2))).expect("laid");
        let why = restored(&fresh, false, &theirs).expect_err("refused");
        assert!(why.contains("the seed of another register"), "{why}");
        // Its register beside it kept with that seed: its own.
        registered(&fresh, 2);
        restored(&fresh, false, &theirs).expect("restored");
        // A verifier that cannot be read is said, never taken for none.
        std::fs::write(copy(&fresh, 1), another_project_s(&key, &alike, Some(2))).expect("laid");
        std::fs::remove_file(beside(&fresh)).expect("gone");
        let verifier = crate::register::directory(&fresh).join(crate::register::VERIFIER);
        std::fs::remove_file(&verifier).expect("taken");
        std::fs::create_dir(&verifier).expect("a directory in its place");
        let why = restored(&fresh, false, &theirs).expect_err("unread");
        assert!(
            why.contains(&format!(
                "reading {}, the register's verifier",
                verifier.display()
            )),
            "{why}"
        );
    }

    /// Technique: fault injection -- the race the review named: the copies
    /// read without the lock, an entry deleted through the guard by another
    /// command, then the vault read. Oracle: what reads as lacking without
    /// the lock is judged again under it and found in step.
    #[test]
    fn a_write_between_the_two_reads_without_the_lock_is_judged_again_under_it() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        put(&project, &key, "x", "1").expect("written");
        let read_first = Written::read(&beside(&project)).expect("read");
        let mut guard = Guard::taken(&project).expect("taken");
        let mut vault = guard.opened_with(&key).expect("it opens");
        assert!(vault.remove("x"));
        guard
            .write(&vault, &atomos_output::Output::kept(false).0)
            .expect("written meanwhile");
        drop(guard);
        let now = vault_of(&project);
        assert!(matches!(
            read_first.standing(&project, Some(&now)).expect("judged"),
            Standing::Lacking { .. }
        ));
        judged(&project, (read_first, Some(now))).expect("in step under the lock");
    }

    /// Verifies: REQ-VAULT-359, the refusal's other way out (the
    /// coordinator's ruling of 2026-12-31 on the block's review: a command,
    /// no deletion by hand). Technique: state transition -- a vault put back
    /// on purpose, rehearsed, then accepted. Oracle: nothing written by the
    /// rehearsal; then in step, the last one kept as the older copy, byte
    /// for byte, and the next write kept as the newest.
    #[test]
    fn a_vault_put_back_on_purpose_is_accepted_and_the_last_one_kept_as_older() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        let before = vault_of(&project);
        put(&project, &key, "wifi", "x").expect("written");
        let last = vault_of(&project);
        std::fs::write(beside(&project), &before).expect("put back on purpose");
        assert!(
            held(&project)
                .is_some_and(|said| said.ends_with(&kept_as_it_is(&project, "it as it is")))
        );
        accepted(&project, true).expect("rehearsed");
        assert_eq!(copies(&project), [last.clone(), before.clone()]);
        assert!(held(&project).is_some());
        accepted(&project, false).expect("accepted");
        assert_eq!(copies(&project), [before.clone(), last]);
        assert_eq!(held(&project), None);
        // In step: nothing to accept, nothing written.
        accepted(&project, false).expect("nothing to accept");
        put(&project, &key, "tsig", "zone again").expect("written");
        assert_eq!(copies(&project)[0], vault_of(&project));
    }

    /// Technique: partition of the copies `atomos vault accept` moves --
    /// one that is the vault already, one that is no vault, the one past the
    /// last three, a vault that is no vault. Oracle: each kept one place
    /// back or let go, by where it was; the vault that is no vault refused.
    #[test]
    fn accepting_keeps_each_copy_one_place_back_and_lets_go_what_is_no_vault() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        for (name, value) in [("a", "1"), ("b", "2")] {
            put(&project, &key, name, value).expect("written");
        }
        let kept = copies(&project);
        // A vault none of the copies is, sealed and not written.
        let made = {
            let guard = Guard::taken(&project).expect("taken");
            let mut vault = guard.opened_with(&key).expect("it opens");
            vault.put("c", &secret("3")).expect("put");
            guard.prepared(&vault).expect("sealed").text().to_owned()
        };
        // The vault the third: kept the newest, the two before it one place
        // back, none let go but itself.
        std::fs::write(beside(&project), &kept[2]).expect("put back");
        let written = Written::read(&beside(&project)).expect("read");
        let accepting = written
            .accepting(&project, Some(&kept[2]))
            .expect("accepting");
        assert!(!accepting.in_step && accepting.there);
        assert_eq!(accepting.kept, [copy(&project, 2), copy(&project, 3)]);
        assert_eq!(accepting.let_go, Vec::<PathBuf>::new());
        std::fs::write(copy(&project, 2), "not a vault\n").expect("damaged");
        let damaged = Written::read(&beside(&project)).expect("read");
        let accepting = damaged
            .accepting(&project, Some(&kept[2]))
            .expect("accepting");
        assert_eq!(accepting.kept, [copy(&project, 2)]);
        assert_eq!(accepting.let_go, [copy(&project, 2)]);
        // A vault none of them is: the oldest let go past the last three.
        let accepting = written.accepting(&project, Some(&made)).expect("accepting");
        assert_eq!(accepting.kept, [copy(&project, 2), copy(&project, 3)]);
        assert_eq!(accepting.let_go, [copy(&project, 3)]);
        let refused = written
            .accepting(&project, Some("not a vault\n"))
            .expect_err("no vault");
        let why = atomos_error::said(refused.as_ref());
        assert!(
            why.contains(&format!("reading {}", beside(&project).display())),
            "{why}"
        );
    }

    /// Verifies: REQ-VAULT-359. Technique: fault-injection -- the brief's "a
    /// power cut between copy and witness at each step": each state a cut
    /// leaves -- the copy written and the vault not (as a write of several
    /// files whose journal was lost leaves it), the vault and the copy and no
    /// witness, the vault and no copy. Oracle: each said with its way out or in
    /// step, and the machine's vault, once built, the one first made.
    #[test]
    fn a_power_cut_between_the_copy_and_the_witness_at_each_step_loses_no_vault() {
        let (_at, project, theirs, _key) = a_project_s_vault();
        let before = vault_of(&project);
        let first = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["tsig"]),
            &atomos_output::Output::kept(false).0,
        )
        .expect("made");
        let built = vault_of(&project);
        let witnessed = project
            .with_extension("keys")
            .join("gw")
            .join(MACHINE_VAULT_KEPT);
        let built_again = |project: &Path| {
            witnessed_as_kept(&as_read(project), "gw", &theirs).expect("held");
            let kept = of_the_machine(
                &as_read(project),
                &theirs,
                "gw",
                &wanted(&["tsig"]),
                &atomos_output::Output::kept(false).0,
            )
            .expect("kept");
            assert_eq!(identity_of(&kept), identity_of(&first));
            assert!(witnessed.is_file(), "its witness written");
        };
        // The copy written, the vault and the witness not.
        std::fs::write(beside(&project), &before).expect("as before");
        std::fs::remove_file(&witnessed).expect("no witness yet");
        assert!(
            held(&project).is_some_and(|said| said.contains("wrote before the last one")),
            "said"
        );
        restored(&project, false, &theirs).expect("restored");
        assert_eq!(vault_of(&project), built);
        built_again(&project);
        // The copy and the vault written, the witness not.
        std::fs::remove_file(&witnessed).expect("no witness yet");
        assert_eq!(held(&project), None);
        built_again(&project);
        // The vault written, its copy not: the newest copy the one before.
        std::fs::remove_file(&witnessed).expect("no witness yet");
        std::fs::write(copy(&project, 1), &before).expect("the copy before");
        std::fs::remove_file(copy(&project, 2)).expect("one copy");
        assert_eq!(held(&project), None, "it holds all the copy holds");
        built_again(&project);
    }

    /// Technique: state transition -- the vault taken away where copies
    /// are kept. Oracle: said, no vault made in its place, the newest put
    /// back whole.
    #[test]
    fn a_vault_gone_where_copies_are_kept_is_said_and_put_back_whole() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let kept = vault_of(&project);
        std::fs::remove_file(beside(&project)).expect("gone");
        assert_eq!(
            held(&project).expect("refused"),
            format!(
                "{} is not there, and {} keeps the vault this computer wrote last: {} puts it \
                 back (`--dry-run` says what comes back), or, where it was taken away to start \
                 anew, {}",
                beside(&project).display(),
                copy(&project, 1).display(),
                restore_of(&project),
                kept_as_it_is(&project, "that there is none")
            )
        );
        let made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        let refused = Guard::taken(&project)
            .expect("taken")
            .write_anew(&made, &atomos_output::Output::kept(false).0)
            .expect_err("no vault made over what was");
        let why = atomos_error::said(refused.as_ref());
        assert!(why.contains("is not there"), "{why}");
        restored(&project, false, &theirs).expect("restored");
        assert_eq!(vault_of(&project), kept);
    }

    /// Verifies: REQ-VAULT-359, a vault taken away to start anew, settled by
    /// a command. Technique: state transition -- the vault taken away,
    /// accepted as none, a vault made anew. Oracle: that there is none kept
    /// as the last written, the last vault kept as older; then nothing to
    /// restore, a vault made anew, and it alone kept.
    #[test]
    fn a_vault_taken_away_to_start_anew_is_accepted_as_none() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let kept = vault_of(&project);
        std::fs::remove_file(beside(&project)).expect("taken away");
        accepted(&project, false).expect("accepted");
        assert_eq!(copies(&project), [String::new(), kept]);
        assert_eq!(held(&project), None);
        restored(&project, false, &theirs).expect("nothing to restore");
        assert!(!beside(&project).exists());
        accepted(&project, false).expect("nothing to accept");
        let made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        Guard::taken(&project)
            .expect("taken")
            .write_anew(&made, &atomos_output::Output::kept(false).0)
            .expect("made anew");
        assert_eq!(copies(&project), [vault_of(&project)]);
    }

    /// Technique: state transition -- a founding taken back. Oracle: the
    /// copies as the lock found them, none.
    #[test]
    fn a_founding_taken_back_takes_its_copy_back() {
        let at = tempfile::tempdir().expect("a directory");
        let project = at.path().join("atomos.project.yaml");
        a_project_s_file(&project);
        let key = PrivateKey::generate().expect("a key");
        let made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        let mut guard = Guard::taken(&project).expect("taken");
        guard
            .write_anew(&made, &atomos_output::Output::kept(false).0)
            .expect("written");
        assert_eq!(copies(&project).len(), 1);
        guard
            .taken_back(&atomos_output::Output::kept(false).0)
            .expect("taken back");
        assert!(copies(&project).is_empty() && !beside(&project).exists());
    }

    /// Technique: fault injection -- a directory where the vault or a copy
    /// is, a copy that is no vault, a vault that is no vault, keys taken out
    /// that are no table. Oracle: each said by its file, never taken for one
    /// in step.
    #[test]
    fn a_vault_or_a_copy_that_cannot_be_read_is_said() {
        let (_at, project, theirs, key) = a_project_s_vault();
        put(&project, &key, "a", "1").expect("written");
        let vault = vault_of(&project);
        std::fs::remove_file(copy(&project, 2)).expect("taken");
        std::fs::create_dir(copy(&project, 2)).expect("a directory in its place");
        let unread = Written::read(&beside(&project)).expect_err("unread");
        let why = atomos_error::said(unread.as_ref());
        assert!(
            why.contains(&format!("reading {}", copy(&project, 2).display())),
            "{why}"
        );
        std::fs::remove_dir(copy(&project, 2)).expect("taken");
        std::fs::write(copy(&project, 1), "not a vault\n").expect("damaged");
        for said in [
            held(&project).expect("said"),
            restored(&project, true, &theirs).expect_err("said"),
        ] {
            assert!(
                said.contains(&format!("reading {}", copy(&project, 1).display())),
                "{said}"
            );
        }
        std::fs::write(copy(&project, 1), &vault).expect("as written");
        std::fs::write(beside(&project), "atomos project vault\nnot a line\n").expect("damaged");
        assert!(
            held(&project).is_some_and(
                |said| said.contains(&format!("reading {}", beside(&project).display()))
            ),
            "said"
        );
        std::fs::remove_file(beside(&project)).expect("taken");
        std::fs::create_dir(beside(&project)).expect("a directory in its place");
        for said in [
            held(&project).expect("said"),
            restored(&project, true, &theirs).expect_err("said"),
        ] {
            assert!(
                said.contains(&format!("reading {}", beside(&project).display())),
                "{said}"
            );
        }
        // The keys taken out, in a line that is no row of their table.
        std::fs::remove_dir(beside(&project)).expect("taken");
        std::fs::write(beside(&project), &vault).expect("as written");
        std::fs::write(taken_out_file(&project), "SHA256:a\tada\tmore\n").expect("damaged");
        assert_eq!(
            held(&project),
            Some(format!(
                "reading {}, the keys this computer took out of the project's vault, which atomos \
                 alone writes: it was changed by hand or damaged, and nothing is written until the \
                 keys directory is put back from its backup -- taking the file away gives up every \
                 key it keeps: line 1 has more columns than its 2, from `more` on",
                taken_out_file(&project).display()
            ))
        );
    }

    /// Technique: partition -- a guard with no copy, and a vault in step.
    /// Oracle: nothing put back, nothing written.
    #[test]
    fn nothing_is_put_back_where_nothing_is_kept_or_the_vault_is_in_step() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        let vault = vault_of(&project);
        let mut guard = Guard::taken(&project).expect("taken");
        put_back(
            &mut guard,
            &Standing::InStep,
            &key,
            &atomos_output::Output::kept(false).0,
        )
        .expect("nothing");
        assert_eq!(vault_of(&project), vault);
        drop(guard);
        std::fs::remove_file(copy(&project, 1)).expect("no copy");
        let mut guard = Guard::taken(&project).expect("taken");
        put_back(
            &mut guard,
            &Standing::InStep,
            &key,
            &atomos_output::Output::kept(false).0,
        )
        .expect("nothing");
        assert_eq!(vault_of(&project), vault);
        assert_eq!(
            Written::read(&beside(&project))
                .expect("read")
                .standing(&project, Some(&vault))
                .expect("read"),
            Standing::InStep
        );
    }

    /// `others` admitted to the vault beside `project` by a write here,
    /// opened with `key`.
    fn admitted_here(project: &Path, key: &PrivateKey, others: &[&PrivateKey]) {
        let mut guard = Guard::taken(project).expect("taken");
        let mut vault = guard.opened_with(key).expect("it opens");
        for other in others {
            vault
                .admit(&other.public().expect("public"))
                .expect("admitted");
        }
        guard
            .write(&vault, &atomos_output::Output::kept(false).0)
            .expect("written");
    }

    /// The vault beside `project` sealed anew by a write here, opened with
    /// `key`, to `key` alone: every other key it was sealed to taken out.
    fn removed_here(project: &Path, key: &PrivateKey) {
        let mut guard = Guard::taken(project).expect("taken");
        let vault = guard.opened_with(key).expect("it opens");
        let rekeyed = vault
            .rekeyed(&[key.public().expect("public")])
            .expect("sealed anew");
        guard
            .write(&rekeyed, &atomos_output::Output::kept(false).0)
            .expect("written");
    }

    /// Where the keys taken out of the vault beside `project` are kept.
    fn taken_out_file(project: &Path) -> PathBuf {
        copy(project, 1).with_extension("taken-out")
    }

    /// The rows of the keys taken out beside `project`: none where none are.
    fn taken_out(project: &Path) -> Vec<String> {
        let text = std::fs::read_to_string(taken_out_file(project)).unwrap_or_default();
        let rows = text.lines().filter(|line| !line.starts_with('#'));
        rows.map(str::to_owned).collect()
    }

    /// The fingerprint of `key`, as the vault names its recipients.
    fn fingerprint(key: &PrivateKey) -> String {
        key.public().expect("public").fingerprint()
    }

    /// The vault beside `project` sealed to `keys` again, each said, taken
    /// out here -- `them` where more than one -- refused in the words a
    /// refusal has to its ways out.
    fn sealed_again(project: &Path, keys: &str, them: bool) -> String {
        format!(
            "{} is sealed to {keys}, which a write on this computer took out of it ({} keeps \
             that): it was sealed to {} again -- by a revert or a copy put back, or by an \
             admission made on another computer, which this computer cannot tell apart --",
            beside(project).display(),
            taken_out_file(project).display(),
            if them { "them" } else { "it" }
        )
    }

    /// The refusal of the vault beside `project` sealed again to `keys`
    /// taken out here, where the vault this computer wrote last is kept.
    fn readmitted(project: &Path, keys: &str, them: bool) -> String {
        let (were, it) = if them {
            ("they were", "them")
        } else {
            ("it was", "it")
        };
        format!(
            "{} and {} puts the vault this computer wrote last, which {} keeps, back in its \
             place (`--dry-run` says what comes back), or, where {were} admitted again on \
             purpose, {} gives {it} the vault back, the last one kept as an older copy",
            sealed_again(project, keys, them),
            restore_of(project),
            copy(project, 1).display(),
            accept_of(project)
        )
    }

    /// Verifies: REQ-VAULT-368; decision 0057 ("leaving rotates what the leaver
    /// could read") and decision 0096 as amended 2027-01-01 (realuse-r35-2).
    /// Technique: state transition over the guarded writes since a key was
    /// taken out here -- none, and one more than [`KEPT`] -- the vault of
    /// before the removal put back after each. Oracle: the key's fingerprint on
    /// the record, in the clear, for its owner alone; the one refusal after
    /// either, and nothing written under it. Breakers: without the record, the
    /// vault put back holds the names the newest copy holds and reads as in
    /// step (the first row); a record that rotated with the copies would be
    /// gone in the second. Escape: ESC-64.
    #[test]
    fn a_vault_put_back_with_a_key_taken_out_here_is_refused_however_much_is_written_after() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_at, project, _theirs, key) = a_project_s_vault();
        let other = PrivateKey::generate().expect("a key");
        admitted_here(&project, &key, &[&other]);
        let sealed_to_both = vault_of(&project);
        assert_eq!(taken_out(&project), Vec::<String>::new(), "none taken out");
        removed_here(&project, &key);
        let row = format!("{}\t", fingerprint(&other));
        for writes in [0, KEPT + 1] {
            for at in 0..writes {
                put(&project, &key, &format!("after-{at}"), "x").expect("written");
            }
            let written = vault_of(&project);
            assert_eq!(
                taken_out(&project),
                std::slice::from_ref(&row),
                "after {writes} writes"
            );
            let mode = std::fs::metadata(taken_out_file(&project))
                .expect("the record")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "its owner's alone");
            std::fs::write(beside(&project), &sealed_to_both).expect("put back");
            let refused = readmitted(&project, &fingerprint(&other), false);
            assert_eq!(held(&project), Some(refused.clone()));
            let why = put(&project, &key, "late", "x").expect_err("refused");
            assert_eq!(why, format!("nothing is written: {refused}"));
            assert_eq!(vault_of(&project), sealed_to_both, "nothing written");
            assert_eq!(taken_out(&project), std::slice::from_ref(&row));
            std::fs::write(beside(&project), &written).expect("as written");
        }
        assert!(!copies(&project).contains(&sealed_to_both));
    }

    /// Verifies: the same. Technique: state transition -- two keys taken out
    /// by one write, an entry deleted after, the vault of before put back,
    /// rehearsed and restored. Oracle: both keys named; the rehearsal says
    /// what comes back, what goes again and whom the vault is sealed to no
    /// more; the vault this computer wrote last back, byte for byte, and
    /// both keys still taken out, by the names they had.
    #[test]
    fn a_removal_put_back_is_restored_whole_and_its_keys_stay_taken_out() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let [first, second] = [(); 2].map(|()| PrivateKey::generate().expect("a key"));
        admitted_here(&project, &key, &[&first, &second]);
        put(&project, &key, "shared", "x").expect("written");
        let sealed_to_all = vault_of(&project);
        removed_here(&project, &key);
        let mut guard = Guard::taken(&project).expect("taken");
        let mut vault = guard.opened_with(&key).expect("it opens");
        assert!(vault.remove("shared"));
        guard
            .write(&vault, &atomos_output::Output::kept(false).0)
            .expect("written");
        drop(guard);
        let written = vault_of(&project);
        std::fs::write(beside(&project), &sealed_to_all).expect("put back");
        let mut both = [fingerprint(&first), fingerprint(&second)];
        both.sort();
        let keys = format!("{} and {}", both[0], both[1]);
        assert_eq!(held(&project), Some(readmitted(&project, &keys, true)));
        let (output, kept) = atomos_output::Output::kept(false);
        restore(
            &project,
            Rehearsal { dry_run: true },
            &Asking::new(true),
            &output,
        )
        .expect("rehearsed");
        // A summary frames and wraps its values: read as its words.
        let words = kept.answered();
        let framed = words.split_whitespace().filter(|word| word.is_ascii());
        let rehearsed = framed.collect::<Vec<_>>().join(" ");
        for row in [
            "Vault would be restored",
            "whole, as it was sealed",
            "Goes again",
            "shared",
            "Sealed no more to",
            &both[0],
            &both[1],
        ] {
            assert!(rehearsed.contains(row), "{row}: {rehearsed}");
        }
        assert_eq!(vault_of(&project), sealed_to_all, "nothing written");
        // Named when they were taken out, by a file that names them no more.
        let named = [
            format!("{}\tfirst", both[0]),
            format!("{}\tsecond", both[1]),
        ];
        std::fs::write(taken_out_file(&project), named.join("\n")).expect("named");
        restored(&project, false, &theirs).expect("restored");
        assert_eq!(vault_of(&project), written, "as it was sealed");
        assert_eq!(held(&project), None);
        assert_eq!(taken_out(&project), named, "the names kept");
    }

    /// Verifies: the same, and its way out where the key was admitted
    /// again on purpose. Technique: state transition -- the key taken out
    /// here, admitted again on another computer, that vault brought here,
    /// accepted rehearsed and for real, and taken out here again. Oracle:
    /// refused as a vault put back is, which this computer cannot tell
    /// apart; the acceptance's summary names the key it gives the vault
    /// back; the record without it then, and with it after the next
    /// removal.
    #[test]
    fn a_key_admitted_again_on_another_computer_is_given_the_vault_back_by_accept() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        let other = PrivateKey::generate().expect("a key");
        admitted_here(&project, &key, &[&other]);
        removed_here(&project, &key);
        let (_there, elsewhere) = another_computer(&project);
        admitted_here(&elsewhere, &key, &[&other]);
        let admitted = vault_of(&elsewhere);
        std::fs::write(beside(&project), &admitted).expect("brought here");
        assert_eq!(
            held(&project),
            Some(readmitted(&project, &fingerprint(&other), false))
        );
        for dry_run in [true, false] {
            let (output, kept) = atomos_output::Output::kept(false);
            accept(&project, Rehearsal { dry_run }, &output).expect("accepted");
            let said = kept.answered();
            assert!(
                said.contains("Given the vault back") && said.contains(&fingerprint(&other)),
                "{said}"
            );
            assert_eq!(taken_out(&project).is_empty(), !dry_run, "{said}");
        }
        assert!(!taken_out_file(&project).exists(), "no key left, no record");
        assert_eq!(held(&project), None);
        assert_eq!(copies(&project)[0], admitted);
        put(&project, &key, "after", "x").expect("written");
        removed_here(&project, &key);
        assert_eq!(taken_out(&project), [format!("{}\t", fingerprint(&other))]);
    }

    /// Verifies: "a fingerprint leaves it only when this computer writes an
    /// admission of that same key again", and what the amended decision
    /// 0096 says this computer does not find. Technique: partition -- the
    /// key admitted again here; the removal written on another computer,
    /// its vault brought here. Oracle: no record here, and the vault of
    /// before the removal put back judged by the copies alone, in step.
    #[test]
    fn a_key_no_write_here_keeps_taken_out_is_on_no_record_here() {
        for again_here in [true, false] {
            let (_at, project, _theirs, key) = a_project_s_vault();
            let other = PrivateKey::generate().expect("a key");
            admitted_here(&project, &key, &[&other]);
            let sealed_to_both = vault_of(&project);
            let (_there, elsewhere) = another_computer(&project);
            let removing = if again_here { &project } else { &elsewhere };
            removed_here(removing, &key);
            assert_eq!(taken_out(removing), [format!("{}\t", fingerprint(&other))]);
            if again_here {
                admitted_here(&project, &key, &[&other]);
            } else {
                std::fs::write(beside(&project), vault_of(&elsewhere)).expect("brought");
                assert_eq!(held(&project), None, "every name the newest holds");
            }
            assert!(!taken_out_file(&project).exists(), "no record here");
            std::fs::write(beside(&project), &sealed_to_both).expect("put back");
            assert_eq!(held(&project), None);
        }
    }

    /// Verifies: the same. Technique: state transition -- the key taken
    /// out, the vault taken away and accepted as none, the vault of before
    /// laid back. Oracle: refused, the restore too, where this computer
    /// keeps no vault it wrote to put back; the acceptance the one way out.
    #[test]
    fn a_vault_sealed_again_where_none_is_kept_is_given_back_by_accept_alone() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let other = PrivateKey::generate().expect("a key");
        admitted_here(&project, &key, &[&other]);
        let sealed_to_both = vault_of(&project);
        removed_here(&project, &key);
        std::fs::remove_file(beside(&project)).expect("taken away");
        accepted(&project, false).expect("that there is none");
        std::fs::write(beside(&project), &sealed_to_both).expect("laid back");
        let said = format!(
            "{} and this computer keeps no vault it wrote to put back in its place: where it was \
             admitted again on purpose, {} gives it the vault back",
            sealed_again(&project, &fingerprint(&other), false),
            accept_of(&project)
        );
        assert_eq!(held(&project), Some(said.clone()));
        for dry_run in [true, false] {
            assert_eq!(restored(&project, dry_run, &theirs), Err(said.clone()));
        }
        assert_eq!(vault_of(&project), sealed_to_both, "nothing written");
        accepted(&project, false).expect("given back");
        assert_eq!(held(&project), None);
    }

    /// Technique: state transition -- a key taken out here, the vault taken
    /// away and accepted as none, one made anew sealed to that key, and
    /// that founding taken back. Oracle: a vault made anew sealed to it an
    /// admission written here, the record without it; the record as the
    /// lock found it after the take-back.
    #[test]
    fn a_founding_taken_back_puts_the_keys_taken_out_back_as_they_were() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        let other = PrivateKey::generate().expect("a key");
        admitted_here(&project, &key, &[&other]);
        removed_here(&project, &key);
        let record = std::fs::read_to_string(taken_out_file(&project)).expect("the record");
        std::fs::remove_file(beside(&project)).expect("taken away");
        accepted(&project, false).expect("that there is none");
        let made = project::Vault::create(&[
            key.public().expect("public"),
            other.public().expect("public"),
        ])
        .expect("a vault");
        let mut guard = Guard::taken(&project).expect("taken");
        guard
            .write_anew(&made, &atomos_output::Output::kept(false).0)
            .expect("written");
        assert!(!taken_out_file(&project).exists(), "admitted again here");
        guard
            .taken_back(&atomos_output::Output::kept(false).0)
            .expect("taken back");
        assert_eq!(
            std::fs::read_to_string(taken_out_file(&project)).expect("the record"),
            record
        );
    }
}
