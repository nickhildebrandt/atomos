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
//! A build, a test and a publication hold the project's vault to the newest
//! copy before they write anything ([`held_to_written`]) -- what they find
//! not in step judged again under the vault's lock, so that a write another
//! command makes meanwhile is never taken for a put-back -- and every write
//! through the guard does again under the lock: a vault this computer wrote
//! before the last one, or one that lacks an entry or a compartment the
//! last one holds, is refused in one sentence naming the two commands that
//! settle it -- `atomos vault restore`, which puts the last one back
//! ([`restore`]), and `atomos vault accept`, which keeps the vault as it is,
//! the last one kept as an older copy ([`accept`]) -- and no file to delete
//! by hand. By the names in the clear (decision 0012), asking nobody
//! anything.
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

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atomos_error::{Context as _, Error};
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

/// The last [`KEPT`] vaults this computer wrote of one project, newest
/// first, as their files hold them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Written {
    /// Where each is kept.
    paths: [PathBuf; KEPT],
    /// What each holds; none where it is not there.
    texts: [Option<String>; KEPT],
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
            *text = match std::fs::read_to_string(path) {
                Ok(read) => Some(read),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(error).with_context(|| format!("reading {}", path.display()));
                }
            };
        }
        Ok(Self { paths, texts })
    }

    /// The newest copy kept: its file and its text, [`NONE`] where the
    /// vault was accepted as not there.
    pub(crate) fn newest(&self) -> Option<(&Path, &str)> {
        self.paths
            .iter()
            .zip(&self.texts)
            .find_map(|(path, text)| Some((path.as_path(), text.as_deref()?)))
    }

    /// The files that keep `text`, the vault about to be written, whose
    /// recipients are `recipients`, as the newest copy: the copies before it
    /// moved one place back and the oldest let go, each one sealed to a key
    /// `recipients` lacks not carried on. Where the vault is `anew`, none
    /// was there when its lock was taken: the copies of a vault that is no
    /// more are none of this one's. Nothing where `text` is the newest
    /// already.
    pub(crate) fn keeping(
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

    /// The files that put the copies back as `found` held them: what a
    /// vault's founding taken back takes back with it.
    pub(crate) fn back_to(&self, found: &Self) -> Vec<Replacement> {
        self.changed_to(found.texts.clone())
    }

    /// What `atomos vault accept` makes of the copies where the vault beside
    /// the project whose file is `project` holds `vault`: it, or [`NONE`]
    /// where it is not there, the newest, and every copy before kept one
    /// place back -- the one it holds already, the one past the last
    /// [`KEPT`] and one that is no vault let go. Moved, no copy is sealed to
    /// a key it was not sealed to.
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
        if let Some(text) = vault {
            project::read(text).with_context(|| format!("reading {}", path.display()))?;
        }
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
        Ok(Accepting {
            in_step,
            there: vault.is_some(),
            // In step, nothing is accepted: none of them changes.
            replacements: if in_step {
                Vec::new()
            } else {
                self.changed_to(after)
            },
            kept,
            let_go,
        })
    }

    /// The copies as `replacements`, put in place, left them.
    pub(crate) fn wrote(&mut self, replacements: &[Replacement]) {
        for replacement in replacements {
            if let Some(at) = self.paths.iter().position(|path| *path == replacement.path) {
                self.texts[at].clone_from(&replacement.after);
            }
        }
    }

    /// Where the vault beside the project whose file is `project`, which
    /// holds `vault` -- none where it is not there -- stands to the newest
    /// copy.
    ///
    /// # Errors
    ///
    /// The vault, or the newest copy, that does not read as a project's
    /// vault -- the copy said with the way out: the vault accepted as it
    /// is.
    pub(crate) fn standing(&self, project: &Path, vault: Option<&str>) -> Result<Standing, Error> {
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
}

/// Every copy kept of the vault at `vault` taken away, each by its name:
/// what a test that lays a project's vault down by hand, as no command
/// does, takes with it, so that what it lays is held to no copy.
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
/// of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Nothing kept, the vault the newest copy, or one that holds every
    /// entry and compartment the newest holds -- written since on another
    /// computer, or by hand.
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
}

impl Standing {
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
            } => {
                return Err(Error::message(format!(
                    "{} is not there, and {} keeps the vault this computer wrote last: {restore} \
                 puts it back (`--dry-run` says what comes back), or, where it was taken away \
                 to start anew, {accept} keeps that there is none, {older}",
                    vault.display(),
                    copy.display()
                )));
            }
            Self::Older { copy, .. } => {
                return Err(Error::message(format!(
                    "{} is a vault this computer wrote before the last one, which {} keeps: it was \
                 put back, and {restore} puts the last one back in its place (`--dry-run` says \
                 what comes back), or, where it was put back on purpose, {accept} keeps it as it \
                 is, {older}",
                    vault.display(),
                    copy.display()
                )));
            }
            Self::Lacking { copy, apart } if apart.only_here.is_empty() => {
                return Err(Error::message(format!(
                    "{} lacks {}, which the vault this computer wrote last holds ({}): it was put \
                 back to one before, or what it lacks was deleted on another computer, and \
                 {restore} puts it back into it (`--dry-run` says what comes back), or, where it \
                 was deleted on purpose, {accept} keeps it as it is, {older}",
                    vault.display(),
                    listed(&apart.only_there),
                    copy.display()
                )));
            }
            Self::Lacking { copy, apart } => {
                return Err(Error::message(format!(
                    "{} lacks {}, which the vault this computer wrote last holds ({}), and holds {}, \
                 which that one lacks: the two were written apart, and nothing is merged until \
                 {restore} puts back what it lacks and keeps what it holds (`--dry-run` says \
                 both), or, where what it lacks was deleted on purpose, {accept} keeps it as it \
                 is, {older}",
                    vault.display(),
                    listed(&apart.only_there),
                    copy.display(),
                    listed(&apart.only_here)
                )));
            }
        }
    }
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
    let written = Written::read(vault)?;
    let text = match std::fs::read_to_string(vault) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("reading {}", vault.display())),
    };
    Ok((written, text))
}

/// `atomos vault restore`: the project's vault beside the project whose
/// file is `project` put back as this computer wrote it last. A vault it
/// wrote before the last one, or none, is given the last one whole, as it
/// was sealed; one that lacks what the last one holds and is none it wrote
/// is given what it lacks, each entry and compartment opened from the copy
/// and sealed into it, and keeps what it holds. Under `--dry-run`, said by
/// the names in the clear, asking nothing.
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
    route.run(putting, || put_back(&mut guard, &standing, &key))?;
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
    guard.put_in_place(&accepting.replacements)?;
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
        Standing::Older { copy, apart, .. } => {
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
        Standing::Lacking { copy, apart } => {
            summary.row([
                "From",
                &format!("{}, what the vault lacks of it", copy.display()),
            ]);
            summary.row(["Comes back", &listed(&apart.only_there)]);
            summary.row(["Kept as the vault holds it", &listed(&apart.only_here)]);
            summary.row(["Kept, held otherwise there", &listed(&apart.otherwise)]);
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

/// The vault `guard` holds put back as `standing` says, opened with `key`:
/// the newest copy whole, or what the vault lacks of it put into it.
///
/// # Errors
///
/// A copy that does not open, or is of another project; one that cannot
/// be written.
pub(super) fn put_back(
    guard: &mut Guard,
    standing: &Standing,
    key: &PrivateKey,
) -> Result<(), Error> {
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
    if !(of_its_register(&project, &copy, &theirs, ours)?) {
        return Err(Error::message(foreign(
            "the seed of another register than this project's",
        )));
    }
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
