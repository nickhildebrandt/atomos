// SPDX-License-Identifier: Apache-2.0

//! The project's one recovery key (Q-384): `atomos init` makes it, `atomos
//! key create recovery` makes it for a project that has none, and `atomos
//! key rotate recovery` replaces it; `atomos admin add --recovery` admits an
//! administrator with it, where no administrator is left to, and `atomos
//! admin confirm` confirms that use.
//!
//! The private half is a code of the recovery engine, whose 27 words are
//! shown once on a terminal -- or written to the file named with
//! `--recovery-key-output`, and nowhere else: a command whose standard output
//! is no terminal and that names no file is refused before its first step
//! (CLI-044, [`Destination`]) -- in the form a person writes on paper by
//! hand and types back ([`RecoveryKey`]): typed on the terminal, or read from
//! the file `--recovery-key-file` names. The public half is the project's
//! file's, under `recovery`, vouched for by the administrator who made it;
//! the vault is encrypted to it beside the administrators, so that it opens
//! with every administrator gone. Every admission it signs is recorded
//! under `recovery.used`, signed by the key, and said by `validate`, `build`
//! and `test` until one administrator who holds `full` -- the one it
//! admitted too -- confirms it, signing the use and the reason (decision
//! 0418 item 4); an approval it signs (`atomos approve --recovery`) is said
//! by the machine that takes it. A read with it is seen by nobody: the
//! vault, and each device's unlock key escrowed to it on the device's ESPs,
//! open with its words offline, a computation on a file that writes
//! nothing, so that the paper's custody is the one wall.
//!
//! Where the project keeps an admission register, the register names its
//! recovery key by an act of its own at every making and replacement --
//! judged before the files are written, logged once the key is said
//! ([`crate::register::recovering`]) -- and logs the admission by the
//! recovery key as a grant the key signs ([`crate::register::Change`]),
//! judged by the register's rule before the files are written.
//!
//! The block is changed by the configuration editor, as the
//! administrators' list is ([`super`]): what is written around it stays as
//! it was.

// What a read with the paper reaches, and that nobody sees it, is said as
// the product does it today (attack-r61-1); where the answer to attack-r61
// D1 changes what the paper reaches, the block that builds it rewrites
// these sentences, the "Use it" row of [`kept_safe`] and the pages that say
// the same.

use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context as _, Error};
use atomos_config::schema::administrators::change::{self, Admission, Change};
use atomos_output::{Disclosure, Output, Summary};
use atomos_recovery::{
    Administrator, Cell, Ceremony, Committed, Confirmed, Correction, Event, Kind as _, Language,
    Ledger, Outcome, Presentation, Print, ProjectRecoveryKey, ROW, ROWS, Surface, Unrooted,
};
use atomos_vault::administrator::{
    Confirmation, Day, PrivateKey, PublicKey, Recovery, RecoveryKey, RecoveryUse, Rotation, Typed,
    covered,
};
use atomos_vault::project;
use atomos_yaml_edit::Replacement;

use super::sheet::{self, Said};
use super::{
    ADMITTING, READABLE, RECOVERY, Undoing, acting, admittee, applied, checked_write, read,
    readable, recipients, same_recipients, taken_away, together,
};
use crate::command_line::arguments::RecoveryWriting;
use crate::derived::Rotations;
use crate::vault::{self, Asking, Performance};

/// The question a new recovery key is confirmed with: its words, typed back
/// from the paper they were written on.
pub(crate) const TYPED_BACK: &str = "the recovery key's 27 words, typed back from your paper";

/// What a ceremony that ended without its key says of the project.
const UNMADE: &str = "Nothing was made: the project and its vault are as they were.";

/// The language the recovery key's words are written in: the command
/// line's, English (CONTRIBUTING §1).
pub(super) const WORDS: Language = Language::English;

/// What `admitted.by` says of an admission the recovery key made.
const BY: &str = atomos_config::schema::recovery::BY;

/// What a recovery key made, or replaced, says where its files fail.
const MAKING: Undoing = Undoing {
    nothing: "no recovery key was made",
    again: "put the project's file and its vault back from the repository, take the key file \
            away, and run it again",
};

/// Where a new recovery key's words go -- a file named, rather than shown --
/// and where its emergency sheet goes, written before they are shown.
pub(crate) type Writing<'a> = (Option<&'a Path>, Option<&'a Path>);

/// The files `writing` names: the words' and the emergency sheet's.
pub(crate) fn written(writing: &RecoveryWriting) -> Writing<'_> {
    (
        writing.recovery_key_output.as_deref(),
        writing.blank_sheet_output.as_deref(),
    )
}

/// Where a new recovery key goes, found before a command's first step
/// (CLI-044): its words to a terminal or a file named for them -- what atomos
/// made and keeps nowhere never reaches a pipe, a redirect or a log -- and
/// its emergency sheet, where one is named.
#[derive(Debug)]
pub(crate) struct Destination {
    /// Where its words go.
    words: Words,
    /// The file its emergency sheet is written to first, which is not
    /// there.
    sheet: Option<PathBuf>,
}

/// Where a new recovery key's words go.
#[derive(Debug)]
enum Words {
    /// Shown on the terminal standard output is.
    Shown(atomos_output::Terminal),
    /// Written to the file `--recovery-key-output` names, which is not there.
    Written(PathBuf),
}

impl Destination {
    /// The file the words are written to, where they are.
    fn file(&self) -> Option<&Path> {
        match &self.words {
            Words::Shown(_) => None,
            Words::Written(file) => Some(file),
        }
    }

    /// The file the emergency sheet is written to, where one is named.
    fn sheet(&self) -> Option<&Path> {
        self.sheet.as_deref()
    }
}

/// What `--recovery-key-output` names, as read: `F`, the file, where it
/// is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Named<F> {
    /// No file: the flag left out.
    Nothing,
    /// A file that is not there.
    Free(F),
    /// `-`, standard output.
    StandardOutput,
    /// A file that is there already.
    Taken(F),
}

/// Where a new recovery key's words go, or why nowhere: `T`, the terminal
/// standard output is, `F`, the file named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict<T, F> {
    /// Shown on the terminal.
    Shown(T),
    /// Written to the file named.
    Written(F),
    /// Refused before the command's first step.
    Refused(Refusal<F>),
}

/// Why a new recovery key's words go nowhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal<F> {
    /// `--recovery-key-output -`: standard output, which they never go to.
    StandardOutput,
    /// `--recovery-key-output` names a file that is there.
    Taken(F),
    /// No file named, and standard output is no terminal.
    NoTerminal,
    /// No file named under `--yes`: nobody writes the words down.
    UnderYes,
}

/// Where a new recovery key's words go (REQ-CLI-207, REQ-VAULT-209,
/// decision 0060 amended 2026-12-26), decided from what was read: the
/// terminal standard output is, if it is one, what `--recovery-key-output`
/// names, and `--yes`. A file named goes first -- written where it is free,
/// refused where it is `-` or there already, a terminal or `--yes` aside;
/// with none named, a terminal shows the words to a person, and a pipe or
/// a script is refused.
pub(crate) fn verdict<T, F>(terminal: Option<T>, named: Named<F>, yes: bool) -> Verdict<T, F> {
    match (named, terminal) {
        (Named::StandardOutput, _) => Verdict::Refused(Refusal::StandardOutput),
        (Named::Taken(file), _) => Verdict::Refused(Refusal::Taken(file)),
        (Named::Free(file), _) => Verdict::Written(file),
        (Named::Nothing, None) => Verdict::Refused(Refusal::NoTerminal),
        (Named::Nothing, Some(_)) if yes => Verdict::Refused(Refusal::UnderYes),
        (Named::Nothing, Some(terminal)) => Verdict::Shown(terminal),
    }
}

/// What `refusal` says, the file named where it is one.
fn refused(refusal: Refusal<&Path>) -> Error {
    match refusal {
        Refusal::StandardOutput => anyhow::anyhow!(
            "--recovery-key-output - would write the recovery key's words to standard output, \
             which they never go to: name a file, or leave the flag out to see them on the \
             terminal. {UNMADE}"
        ),
        Refusal::Taken(file) => taken(file),
        Refusal::NoTerminal => anyhow::anyhow!(
            "the recovery key's words are shown only on a terminal, and standard output is \
             none: name a file for them with --recovery-key-output <PATH>. {UNMADE}"
        ),
        Refusal::UnderYes => anyhow::anyhow!(
            "under --yes nobody writes the recovery key's words down from the terminal: a \
             script writes them to a file with --recovery-key-output <PATH> and reads them back \
             from it with --recovery-key-file <PATH>. {UNMADE}"
        ),
    }
}

/// Where a new recovery key goes, as `writing` names it and [`verdict`]
/// decides, `yes` for a run under `--yes`: its words to the file named,
/// which must not be there, or to the terminal standard output is; its
/// emergency sheet to a file of its own, which must not be there either.
///
/// # Errors
///
/// A file named that is there, `-` for the words -- standard output, which
/// they never go to (CLI-026, CLI-044) -- one file named for both, neither
/// a file named for the words nor a terminal, or no file named under
/// `--yes`: nothing is made.
pub(crate) fn destination(
    (file, sheet): Writing<'_>,
    output: &Output,
    yes: bool,
) -> Result<Destination, Error> {
    if let Some(sheet) = sheet {
        free(sheet)?;
        anyhow::ensure!(
            !file.is_some_and(|file| one_file_named(file, sheet)),
            "--recovery-key-output and --blank-sheet-output name one file: the words and the \
             emergency sheet go to two"
        );
    }
    let named = match file {
        None => Named::Nothing,
        Some(file) if file == Path::new("-") => Named::StandardOutput,
        Some(file) if file.exists() => Named::Taken(file),
        Some(file) => Named::Free(file),
    };
    let words = match verdict(output.terminal(), named, yes) {
        Verdict::Shown(terminal) => Words::Shown(terminal),
        Verdict::Written(file) => Words::Written(file.to_owned()),
        Verdict::Refused(refusal) => return Err(refused(refusal)),
    };
    Ok(Destination {
        words,
        sheet: sheet.map(Path::to_owned),
    })
}

/// Before the first step of a command that makes a key: where it goes, and
/// that its words can be typed back -- with the secrets `besides` the
/// command needs (CLI-044, CLI-026). A script's words go to a file: under
/// `--yes` nobody writes them down from the terminal, and a file read back
/// could hold no words made a moment before.
///
/// # Errors
///
/// As [`destination`]; the words for the terminal under `--yes`; a
/// person's run with no terminal to type the words back on; a person's
/// words read back from the file they are written to; and a secret that
/// cannot be had, or whose file cannot be read.
pub(crate) fn ready_to_make(
    writing: Writing<'_>,
    besides: &[&atomos_tui::Secret],
    (sources, output): (&vault::Sources, &Output),
) -> Result<Destination, Error> {
    let destination = destination(writing, output, sources.yes())?;
    let typed_back = sources.recovery_key(TYPED_BACK);
    // A person types the words back from the paper: with no terminal to do
    // it on, no file is offered in its place (decision 0060, amended
    // 2026-12-26).
    if !sources.yes() && typed_back.typed() && !atomos_tui::attended() {
        anyhow::bail!(
            "the new recovery key's words are typed back from the paper, on a terminal, and \
             there is none here to type them on: run it on a terminal. {UNMADE}"
        );
    }
    // A person's words read back from the file they are written to would
    // match themselves and prove no paper (decision 0060, amended
    // 2026-12-26): said before the first step, where the two flags name one
    // file however it is spelt -- and under another name, or through a
    // link, that file is not there yet, which the check below refuses.
    if let (Some(written), atomos_tui::Source::File(read)) =
        (destination.file(), typed_back.source())
        && !sources.yes()
        && one_file_named(written, read)
    {
        anyhow::bail!(
            "{} {} names the file the words are written to, which would match itself and prove \
             no paper: type the 27 words back from the paper you write them on. {UNMADE}",
            vault::RECOVERY_KEY_FILE,
            read.display()
        );
    }
    let needed: Vec<&atomos_tui::Secret> = besides
        .iter()
        .copied()
        .chain(std::iter::once(&typed_back))
        .collect();
    sources.ready(&needed)?;
    // Every file named checked without being read, before the first step
    // ([`atomos_tui::Secret::readable`]) -- but the one a script's words
    // are read back from where they are written to it first, not there
    // yet. A person's of their own is there before it.
    for secret in besides {
        secret.readable()?;
    }
    if let atomos_tui::Source::File(read) = typed_back.source()
        && !destination
            .file()
            .is_some_and(|written| one_file_named(written, read))
    {
        typed_back.readable()?;
    }
    Ok(destination)
}

/// `atomos key create recovery`: a recovery key for the project whose file
/// is `project`, which has none -- vouched for by the administrator at the
/// keyboard, the vault encrypted to it as well, once its words are shown --
/// or written to the file `writing` names -- and typed back from the paper;
/// its emergency sheet written first, where `writing` names one, and its
/// print recorded. Rehearsed, every check its run makes -- the secrets'
/// sources among them, checked without reading them -- and nothing written
/// or asked (CLI-060).
///
/// # Errors
///
/// A project that has one, a file named that is there, an administrator who
/// is none or whose key has expired, a vault whose recipients differ from
/// the list, words not typed back, or a file that cannot be written.
pub(crate) fn made(
    project: &Path,
    writing: Writing<'_>,
    performance: &Performance,
    output: &Output,
) -> Result<(), Error> {
    // What refuses the key without a passphrase, refused before one is
    // asked -- in a rehearsal too; `made_with` holds to it again once it is.
    let before = read(project)?;
    unrooted(project, &before)?;
    // A rehearsal never asks for the key, so no read from the opened vault
    // follows it: held to what the vault's names alone tell, and saying
    // where they cannot tell whether a register was begun.
    match performance {
        Performance::Rehearsed { .. } => crate::register::writable_unasked(project, output)?,
        Performance::Performed(_) => crate::register::writable(project, output)?,
    }
    let sources = performance.sources();
    let destination = ready_to_make(
        writing,
        &[&sources.passphrase(vault::KEY_PASSPHRASE)],
        (sources, output),
    )?;
    let asking = match performance {
        Performance::Rehearsed { .. } => {
            return made_rehearsed(project, &before, writing, (sources, output));
        }
        Performance::Performed(asking) => asking,
    };
    vault::asked_for_opening(asking)?;
    let own = vault::administrator_key(asking)?;
    made_with(
        &mut vault::Guard::taken(project)?,
        &own,
        &destination,
        (asking, output),
    )
}

/// [`made`] rehearsed, once the project `before` -- whose file is
/// `project` -- is found to have no recovery key and the words found to go
/// where the run's would ([`ready_to_make`]: a file under `--yes`, and typed
/// back on a terminal or read back from the file named), every secret's
/// source checked without being read: the vault there, and the key at the
/// keyboard, by its public half, an owner's -- what would be done said, and
/// nothing written or asked (CLI-060).
///
/// # Errors
///
/// No vault, and a key that is no owner's.
fn made_rehearsed(
    project: &Path,
    before: &atomos_config::project::Project,
    writing: Writing<'_>,
    (sources, output): (&vault::Sources, &Output),
) -> Result<(), Error> {
    let typed_back = sources.recovery_key(TYPED_BACK);
    let back = if typed_back.typed() {
        "typed back from the paper".to_owned()
    } else {
        format!("read back from {}", typed_back.source())
    };
    let vault = vault::existing(project)?;
    let admin = super::acting_rehearsed(project)?;
    let mut summary = Summary::new("Recovery key would be made");
    summary.row(["Scope", &before.name.value]);
    summary.row(["Made by", &admin.name]);
    if let Some(sheet) = writing.1 {
        summary.row([
            "Emergency sheet",
            &format!("written to {}, and its print recorded", sheet.display()),
        ]);
    }
    summary.row([
        "Words",
        &writing.0.map_or_else(
            || format!("shown once, and {back}"),
            |file| format!("written to {}, and {back}", file.display()),
        ),
    ]);
    summary.row([
        "Vault",
        &format!("{}, encrypted to it as well", vault.display()),
    ]);
    summary.row([
        "Asked when it runs",
        "the passphrase of your administrator key, which opens the vault",
    ]);
    output.summary(&summary);
    Ok(())
}

/// The recovery key the project `before`, whose file is `project`, lacks:
/// refused where it has one.
///
/// # Errors
///
/// A project that has one, said with the day it was made.
fn unrooted(
    project: &Path,
    before: &atomos_config::project::Project,
) -> Result<Unrooted<ProjectRecoveryKey>, Error> {
    Unrooted::of(&Recorded::of(before)).with_context(|| {
        let made = before
            .recovery
            .as_ref()
            .map_or("", |recovery| recovery.created.value.as_str());
        format!(
            "{} has a recovery key already, made {made}: `atomos key rotate recovery` replaces \
             it",
            project.display()
        )
    })
}

/// [`made`], with the administrator's key open already -- what `atomos init`
/// asks once, for the project and its first administrator -- under
/// `guard`, the project's vault's, held by the caller.
///
/// # Errors
///
/// As [`made`].
pub(crate) fn made_with(
    guard: &mut vault::Guard,
    own: &PrivateKey,
    destination: &Destination,
    (asking, output): (&Asking, &Output),
) -> Result<(), Error> {
    let project = &guard.project().to_owned();
    let before = read(project)?;
    let mut recorded = Recorded::of(&before);
    let first = unrooted(project, &before)?;
    let (file, sheet) = (destination.file(), destination.sheet());
    let admin = acting(project, own)?;
    // What would refuse the key is found before its words are shown, so
    // that nobody writes a paper for nothing -- and stays found: the vault's
    // lock, held by `guard` over the reading, the words written down and
    // typed back, and the writing, lets no change be made meanwhile.
    let listed = recipients(project, &before)?;
    same_recipients(project, &guard.opened_with(own)?, &listed)?;
    crate::register::writable_with(project, own, output)?;
    let ceremony = Ceremony::begin(&first, WORDS).context("making the recovery key")?;
    let scope = before.name.value.clone();
    let said = Said::of(project, &before, &admin.name);
    sheet_first(&said, &scope, sheet, output)?;
    let (committed, event) = taken_back(
        written_down(ceremony, (&scope, destination), (asking, output)),
        (sheet, HELD_SHEET),
    )?;
    let done = (|| {
        let key = RecoveryKey::committed(&committed, &scope)?;
        let record = Recovery {
            key: key.public()?,
            created: Day::today(),
            scope: scope.clone(),
        };
        let signature = record.made_by(own)?.to_string();
        let printed = printed(sheet, &said, (&record, own))?;
        // The register's act naming it judged before anything is written.
        let logging = crate::register::recovering(guard, own, &record.key, output)?;
        let original = crate::reading::hand_written(project)?;
        let edit = Change::RecoveryMade {
            record: &record,
            by: &admin.name,
            signature: &signature,
        };
        let changed = change::changed(&original, &with_print(edit, printed.as_ref(), &admin.name))?;
        let mut opened = guard.opened_with(own)?;
        same_recipients(project, &opened, &recipients(project, &before)?)?;
        readable(project, &changed)?;
        opened.admit(&record.key)?;
        opened.anchored(&vault::anchor_for(project, &changed)?)?;
        let sealed = guard.prepared(&opened)?;
        project::Vault::open(sealed.text(), key.key())
            .context("opening the vault with the new key")?;
        crate::register::pended(logging.as_ref())?;
        put_in_place(project, (&original, changed), &sealed)?;
        Ok((record, sealed.replacements(), opened, logging))
    })();
    let (record, written, mut opened, logging) =
        taken_back(taken_back(done, (file, HELD_KEY)), (sheet, HELD_SHEET))?;
    guard.wrote(&written);
    let path = guard.path().to_owned();
    recorded.record(event);

    let mut summary = Summary::new("Recovery key made");
    summary.row(["Fingerprint", &record.key.fingerprint()]);
    summary.row(["Scope", &record.scope]);
    summary.row(["Made by", &admin.name]);
    summary.row([
        "Vault",
        &format!("{}, encrypted to it as well", path.display()),
    ]);
    summary.row(["Recorded", &recorded.said()]);
    output.summary(&summary);
    // Logged once the key is said: a register that is not written now
    // logs it at its next write, and the key is never lost to it.
    crate::register::listed((guard, &mut opened), logging, output)
}

/// `atomos key rotate recovery`: the project's recovery key replaced
/// by a new one, vouched for by the administrator at the keyboard; the old
/// one kept under `rotated` with the day and who replaced it, so that what it
/// signed before is still read; the vault encrypted anew, to a new key of
/// its own, for the administrators and the new key. Shown, or written to the
/// file `writing` names, and typed back from the paper before anything is
/// changed; its blank sheet written first, where `writing` names one.
///
/// What it closes: the project's vault as written from today opens with no
/// copy of the old paper, and what the old key signs is taken only where
/// its replacement covers it. What it leaves: every device installed from an
/// image built while the old key was the project's keeps its unlock key
/// escrowed to the old paper on its ESPs until that device's escrow is
/// renewed, which the summary says by the machines the project lists with a
/// vault, and for every device of a machine it no longer lists so
/// ([`still_opened`]). And an older copy of an ESP keeps that escrow
/// whatever is renewed.
///
/// # Errors
///
/// A project with no recovery key, a file named that is there, an
/// administrator who is none or whose key has expired, a vault whose
/// recipients differ from the list, words not typed back, or a file that
/// cannot be written.
pub(crate) fn rotated(
    project: &Path,
    writing: Writing<'_>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    replaceable(project, output)?;
    let destination = ready_to_make(
        writing,
        &[&asking.passphrase(vault::KEY_PASSPHRASE)],
        (asking.sources(), output),
    )?;
    let replacing = replacing(project);
    vault::asked_for_opening(asking)?;
    let own = vault::administrator_key(asking)?;
    rotated_with(project, (&own, &replacing), &destination, (asking, output))
}

/// The project whose file is `project`, read, and its recovery key: refused
/// where it has none to replace, or where its register takes no act now as
/// far as it can be told before the key is asked for
/// ([`crate::register::writable`]: lost, or its directory there beside no
/// vault -- one begun with another vault is refused once the key opens the
/// vault, [`crate::register::writable_with`]).
///
/// # Errors
///
/// As said, or a project that does not read.
pub(crate) fn replaceable(
    project: &Path,
    output: &Output,
) -> Result<
    (
        atomos_config::project::Project,
        atomos_config::schema::recovery::Recovery,
    ),
    Error,
> {
    let before = read(project)?;
    let recovery = before.recovery.clone().with_context(|| {
        format!(
            "{} has no recovery key to replace: `atomos key create recovery` makes one",
            project.display()
        )
    })?;
    crate::register::writable(project, output)?;
    Ok((before, recovery))
}

/// What a replacement of the project's recovery key reads of its machines
/// before anything is changed, in one reading: how each key the project
/// derives is made anew, and the devices whose unlock key the old key keeps.
#[derive(Debug)]
pub(crate) struct Replacing {
    /// How each key the project derives is made anew.
    pub(crate) rotations: Rotations,
    /// The devices whose unlock key is escrowed to the recovery key.
    escrowed: Escrowed,
}

/// The [`Replacing`] of the project whose file is `project`: its machines
/// read once -- or, where they do not read, why, said by both.
pub(crate) fn replacing(project: &Path) -> Replacing {
    replacing_read(crate::reading::resolution(project))
}

/// [`replacing`], of the project's file as `source` says it: the file a
/// command is about to write. A successor removing the one gone reads it
/// so -- the file before, of two persons without a plane, is one no
/// machine reads (D-20261229-2152-16), the file after, of one, is; the
/// machines, and so what they derive and escrow, are the same in both.
pub(crate) fn replacing_after(project: &Path, source: String) -> Replacing {
    replacing_read(crate::reading::resolution_of(project, source))
}

/// The [`Replacing`] of a project read as `read`, or why it did not read.
fn replacing_read(read: Result<std::sync::Arc<crate::reading::Resolution>, Error>) -> Replacing {
    let read = read.and_then(|read| {
        let machines = read.machines()?;
        Ok(Replacing {
            rotations: crate::derived::rotations_of(machines),
            escrowed: escrowed(&read.project().machines, machines),
        })
    });
    read.unwrap_or_else(|error| {
        let why = atomos_error::said(error.as_ref());
        Replacing {
            rotations: Rotations::Unread(why.clone()),
            escrowed: Escrowed::Unread(why),
        }
    })
}

/// [`rotated`], with the administrator's key open already and the project's
/// machines read before anything was changed, as `replacing` says them: what
/// `atomos admin remove --rotate-recovery` does before it removes.
///
/// # Errors
///
/// As [`rotated`].
pub(crate) fn rotated_with(
    project: &Path,
    (own, replacing): (&PrivateKey, &Replacing),
    destination: &Destination,
    (asking, output): (&Asking, &Output),
) -> Result<(), Error> {
    let display = project.display().to_string();
    let (file, sheet) = (destination.file(), destination.sheet());
    let (before, recovery) = replaceable(project, output)?;
    let recovery = &recovery;
    let mut recorded = Recorded::of(&before);
    let admin = acting(project, own)?;
    let old = atomos_config::schema::recovery::read(&display, recovery)?;
    let listed = recipients(project, &before)?;
    same_recipients(project, &vault::opened_with(project, own)?, &listed)?;
    // Whether a register was begun: the vault the key opens says it.
    crate::register::writable_with(project, own, output)?;
    let authority = Administrator::signed(&own.public()?.fingerprint());
    let ceremony = Ceremony::replace(&authority, WORDS).context("making the recovery key")?;
    let scope = before.name.value.clone();
    let said = Said::of(project, &before, &admin.name);
    sheet_first(&said, &scope, sheet, output)?;
    let (committed, event) = taken_back(
        written_down(ceremony, (&scope, destination), (asking, output)),
        (sheet, HELD_SHEET),
    )?;
    let done = (|| {
        let key = RecoveryKey::committed(&committed, &scope)?;
        let record = Recovery {
            key: key.public()?,
            created: Day::today(),
            scope: scope.clone(),
        };
        let signature = record.made_by(own)?.to_string();
        let printed = printed(sheet, &said, (&record, own))?;
        // The vault's lock taken first: the register's checkpoint seed,
        // where it is made, is written through it too. The register's act
        // naming it judged before anything is written.
        let mut guard = vault::Guard::taken(project)?;
        let logging = crate::register::recovering(&mut guard, own, &record.key, output)?;
        // The replacement linked to what the old key made: the uses that
        // stand, which nothing it signs after is taken for.
        let read_uses = atomos_config::schema::recovery::uses(&display, recovery)?;
        let linked = Rotation {
            replaced: old.clone(),
            by: record.clone(),
            uses: read_uses.len(),
            covers: covered(&read_uses),
        }
        .signed_by(own)?
        .to_string();
        let original = crate::reading::hand_written(project)?;
        let edit = Change::RecoveryRotated {
            old: &old,
            new: &record,
            by: &admin.name,
            signature: &signature,
            uses: read_uses.len(),
            link: &linked,
        };
        let changed = change::changed(&original, &with_print(edit, printed.as_ref(), &admin.name))?;
        let opened = guard.opened_with(own)?;
        let listed = recipients(project, &before)?;
        same_recipients(project, &opened, &listed)?;
        readable(project, &changed)?;
        let keys = replaced(
            listed.into_iter().map(|each| each.key),
            &old.key,
            &record.key,
        );
        let mut rekeyed = opened.rekeyed(&keys)?;
        rekeyed.anchored(&vault::anchor_for(project, &changed)?)?;
        let sealed = guard.prepared(&rekeyed)?;
        for opener in [own, key.key()] {
            let again = project::Vault::open(sealed.text(), opener)
                .context("opening the vault encrypted anew")?;
            super::renew::alike(&opened, &again)?;
        }
        crate::register::pended(logging.as_ref())?;
        put_in_place(project, (&original, changed), &sealed)?;
        guard.wrote(&sealed.replacements());
        Ok((record, guard, rekeyed, logging))
    })();
    let (record, mut guard, mut rekeyed, logging) =
        taken_back(taken_back(done, (file, HELD_KEY)), (sheet, HELD_SHEET))?;
    recorded.record(event);

    let mut summary = Summary::new("Recovery key replaced");
    summary.row(["Fingerprint", &record.key.fingerprint()]);
    summary.row(["Scope", &record.scope]);
    summary.row([
        "Replaced",
        &format!(
            "{}, made {}: the project's vault as written from now does not open with it, and \
             it admits nobody",
            old.key.fingerprint(),
            old.created
        ),
    ]);
    summary.row(["Made by", &admin.name]);
    summary.row([
        "Vault",
        &format!(
            "{}, encrypted anew, to the new key in place of the old",
            guard.path().display()
        ),
    ]);
    // What the replacement leaves to the old paper. Whether a device gets
    // a new key of its own after it is the owner's question esc-1
    // (offene-fragen.md), and 04-escrowrotation renews the escrows: the
    // block that changes either rewrites this row, the documentation of
    // `rotated` and the pages that say the same.
    summary.row(["Still opens", &still_opened(&replacing.escrowed)]);
    summary.row(["Recorded", &recorded.said()]);
    summary.section("To rotate, where the old key may have been seen");
    super::each_to_rotate(&mut summary, &rekeyed, &replacing.rotations);
    output.summary(&summary);
    // Logged once the key is said: a register that is not written now
    // logs it at its next write, and the key is never lost to it.
    crate::register::listed((&mut guard, &mut rekeyed), logging, output)
}

/// `keys`, the old recovery key `old` among them replaced by `new`.
fn replaced(
    keys: impl Iterator<Item = PublicKey>,
    old: &PublicKey,
    new: &PublicKey,
) -> Vec<PublicKey> {
    keys.map(|key| if key == *old { new.clone() } else { key })
        .collect()
}

/// The devices of a project whose unlock key an installation escrowed to
/// its recovery key on their ESPs, as far as its machines' files say them:
/// what a replacement of the key leaves open to the old paper, as a device's
/// key is made at its installation alone (D-20261227-1526-11). An escrow
/// lies on the device's disk, not in a file: a device installed from a
/// machine the project has since taken out, renamed or left without a vault
/// keeps it, and no file names it any more.
#[derive(Debug, PartialEq, Eq)]
enum Escrowed {
    /// Every machine the project lists that keeps a vault, in the project's
    /// order.
    Read {
        /// Each single machine and each member of a pair, by its name.
        named: Vec<String>,
        /// Each class, by its name: its devices are told apart by the
        /// installer alone.
        classes: Vec<String>,
    },
    /// The project's machines do not read, for the reason it holds.
    Unread(String),
}

/// The [`Escrowed`] of a project whose machines' entries are `entries`,
/// assembled as `machines`: each machine that keeps a vault -- atomos Setup
/// makes the device's unlock key as it installs the vault, whichever way
/// opens it, and escrows it to the recovery key the image carries
/// (`atomos_tpm::device`); a machine with no vault has no such key.
fn escrowed(
    entries: &[atomos_config::project::Entry],
    machines: &[crate::reading::Machine],
) -> Escrowed {
    let (mut named, mut classes) = (Vec::new(), Vec::new());
    for machine in machines {
        if machine.config.vault.is_none() {
            continue;
        }
        let class = entries.iter().any(|entry| {
            entry.name.value == machine.name
                && entry.instances.value == atomos_config::project::Instances::Many
        });
        if class {
            classes.push(machine.name.clone());
        } else {
            named.push(machine.name.clone());
        }
    }
    Escrowed::Read { named, classes }
}

/// Every device installed from a machine no file of the project names with
/// a vault any more: what no list of the project's can name.
const UNLISTED: &str = "every device installed from a machine the project no longer lists with a \
                        vault";

/// What the old recovery key still opens once replaced, for the devices
/// `escrowed` names and those of machines the project no longer lists with
/// a vault: their unlock key, escrowed to it on their ESPs, and with it
/// their vault and pools, to whoever holds the old paper and a device's disk
/// or a copy of its ESP.
fn still_opened(escrowed: &Escrowed) -> String {
    let which = match escrowed {
        Escrowed::Read { named, classes } if named.is_empty() && classes.is_empty() => {
            format!("{UNLISTED} (none it lists keeps one now)")
        }
        Escrowed::Read { named, classes } => {
            let mut each: Vec<String> = named.clone();
            each.extend(
                classes
                    .iter()
                    .map(|class| format!("every device of the class {class}")),
            );
            format!("{} and {UNLISTED}", each.join(", "))
        }
        Escrowed::Unread(why) => {
            format!("every device of the project, whose machines do not read ({why})")
        }
    };
    format!(
        "the unlock key of {which}, escrowed to the old key on the ESPs of each device installed \
         from an image built while it was the project's: with a device's disk or a copy of its \
         ESP, the old paper opens that device's vault and pools until its escrow is renewed, and \
         an older copy of an ESP whatever is renewed"
    )
}

/// The emergency sheet of the recovery key of the project `scope`, saying
/// `said`, and the cold-start card after it ([`sheet::papers`]), written to
/// `sheet` where one is named -- before its words are shown, so that they
/// go onto it: the key's 27 numbered boxes, empty, a file any printer may
/// print, the words then written in by hand.
///
/// # Errors
///
/// A file that is there, one that cannot be written, or a paper the
/// writer cannot set.
fn sheet_first(
    said: &Said,
    scope: &str,
    sheet: Option<&Path>,
    output: &Output,
) -> Result<(), Error> {
    let Some(file) = sheet else {
        return Ok(());
    };
    let papers = sheet::papers(said, scope)?;
    free(file)?;
    kept_new(file, &papers, READABLE)?;
    let mut summary = Summary::new("Emergency sheet written");
    summary.row(["Written to", &file.display().to_string()]);
    summary.row([
        "Print it",
        "now, on any printer, on A4 or Letter: the emergency sheet -- the project, what the \
         sheet may do, the key's 27 numbered boxes, empty, and where it is kept -- then the \
         cold-start card, which holds no secret. Write the words in by hand as they are shown",
    ]);
    output.summary(&summary);
    Ok(())
}

/// `made`, the change that writes a new recovery key, and the record of
/// its emergency sheet's print by `by` after it, where one was printed.
fn with_print<'a>(
    made: Change<'a>,
    printed: Option<&'a (atomos_vault::administrator::Sheet, String)>,
    by: &'a str,
) -> Vec<Change<'a>> {
    let mut changes = vec![made];
    changes.extend(printed.map(|(printed, signature)| Change::SheetPrinted {
        printed,
        by,
        signature,
    }));
    changes
}

/// The print of the emergency sheet saying `said`, where `sheet` names its
/// file, as the administrator whose key is `own` signs it, of the recovery
/// key `record`: the record and the signature.
///
/// # Errors
///
/// A key that cannot sign.
fn printed(
    sheet: Option<&Path>,
    said: &Said,
    (record, own): (&Recovery, &PrivateKey),
) -> Result<Option<(atomos_vault::administrator::Sheet, String)>, Error> {
    sheet
        .map(|_| {
            let printed = said.sheet(record.key.fingerprint());
            let signature = printed.signed_by(own)?.to_string();
            Ok((printed, signature))
        })
        .transpose()
}

/// The project's record of its recovery key, its file's `recovery` block:
/// whether it holds one, and what this command recorded in it.
struct Recorded {
    /// Whether the file names a recovery key.
    rooted: bool,
    /// The events of this command.
    events: Vec<Event<ProjectRecoveryKey>>,
}

impl Recorded {
    /// The record the project `read` keeps.
    fn of(read: &atomos_config::project::Project) -> Self {
        Self {
            rooted: read.recovery.is_some(),
            events: Vec::new(),
        }
    }

    /// What was recorded, as a summary says it: each act, and who did it.
    fn said(&self) -> String {
        self.events
            .iter()
            .map(|event| match event.by() {
                Some(by) => format!("{}, by {by}", event.act().word()),
                None => event.act().word().to_owned(),
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl Ledger<ProjectRecoveryKey> for Recorded {
    fn rooted(&self) -> bool {
        self.rooted
    }

    fn record(&mut self, event: Event<ProjectRecoveryKey>) {
        self.events.push(event);
    }
}

/// The title of the box a new key's words are shown or said written in.
const TO_WRITE_DOWN: &str = "Recovery key to write down";

/// The new code of `ceremony` for the scope `name` shown on the terminal --
/// or written to the file `destination` names, for its owner alone and
/// never over another -- to be written down on paper, and typed back from
/// it: the code committed, and its event. Nothing of the project is changed
/// before; and where it is not typed back, the file is taken away again.
///
/// # Errors
///
/// The file is there, the words were not typed back -- nothing typed, or
/// three times wrong -- or ten minutes passed without input.
fn written_down(
    mut ceremony: Ceremony<ProjectRecoveryKey>,
    (name, destination): (&str, &Destination),
    (asking, output): (&Asking, &Output),
) -> Result<(Committed<ProjectRecoveryKey>, Event<ProjectRecoveryKey>), Error> {
    let started = Instant::now();
    ceremony.show(started.elapsed());
    match &destination.words {
        Words::Written(file) => {
            let presentation = ceremony.presentation(Surface::File, name)?;
            kept_new(
                file,
                presentation.rows_text().expose_secret().as_bytes(),
                0o600,
            )?;
            let mut summary = Summary::new(TO_WRITE_DOWN);
            summary.row(["Key", presentation.title()]);
            summary.row([
                "Written to".to_owned(),
                format!("{}, for you alone", file.display()),
            ]);
            summary.section(KEEP_IT);
            for row in kept_safe(true) {
                summary.row(row);
            }
            output.summary(&summary);
        }
        Words::Shown(terminal) => {
            let mut disclosure = Disclosure::new(TO_WRITE_DOWN);
            shown(
                &mut disclosure,
                &ceremony.presentation(Surface::Terminal, name)?,
            );
            disclosure.section(KEEP_IT);
            for row in kept_safe(false) {
                disclosure.row(row);
            }
            output.disclose(&disclosure, terminal);
        }
    }
    let typed = typed_back(ceremony, &started, (asking, output));
    let confirmed = taken_back(typed, (destination.file(), HELD_KEY))?;
    Ok(confirmed.commit())
}

/// Whether `one` and `other` name one file, compared before either need be
/// there: each its name in the directory it is in, that directory as it
/// is reached -- every `.`, `..` and link of it followed -- so that
/// `words.txt`, `./words.txt`, `sub/../words.txt` and the working
/// directory's path by a link to it are one; a directory not made yet as
/// it is spelt. A link to the file the words go to, or another name of it,
/// is no file before they are written, and is refused there as one that
/// cannot be read ([`ready_to_make`]).
fn one_file_named(one: &Path, other: &Path) -> bool {
    let placed = |path: &Path| {
        let absolute = std::path::absolute(path).ok()?;
        let directory = absolute.parent()?;
        let reached = std::fs::canonicalize(directory).unwrap_or_else(|_| directory.to_owned());
        Some(reached.join(absolute.file_name()?))
    };
    matches!((placed(one), placed(other)), (Some(one), Some(other)) if one == other)
}

/// The words of `ceremony`, written, typed back from the paper -- asked
/// again after a mistake, which names its place and not its word -- until
/// they match, or the ceremony ends; read from a file, once.
///
/// # Errors
///
/// Nothing typed, three wrong, a file's words wrong, or ten minutes without
/// input: the key is void, and nothing was made.
fn typed_back(
    mut ceremony: Ceremony<ProjectRecoveryKey>,
    started: &Instant,
    (asking, output): (&Asking, &Output),
) -> Result<Confirmed<ProjectRecoveryKey>, Error> {
    ceremony.written(started.elapsed())?;
    let given = asking.recovery_key(TYPED_BACK);
    loop {
        let typed = given
            .text()
            .with_context(|| format!("asking for {TYPED_BACK}"))?;
        // Nothing typed -- the end of input, or Enter alone -- ends it: the
        // person stopped.
        anyhow::ensure!(
            !typed.expose_secret().trim().is_empty(),
            "nothing was typed back: the key is void -- destroy any paper you wrote it on. {UNMADE}"
        );
        match ceremony.confirm(typed.expose_secret(), started.elapsed()) {
            Outcome::Confirmed(confirmed) => return Ok(confirmed),
            // A file says the same again: what was read from one is
            // corrected there, never asked again.
            Outcome::Again(_, mistake) if !given.typed() => anyhow::bail!(
                "{mistake}: the words read from {} are not the ones shown, and the key is void \
                 -- destroy any paper you wrote it on. {UNMADE}",
                given.source()
            ),
            Outcome::Again(again, mistake) => {
                let mut summary = Summary::new("Not the words shown");
                summary.row(["Paper", &mistake.to_string()]);
                summary.row([
                    "Again",
                    "type the 27 words back from your paper once more; a third mistake ends it",
                ]);
                output.summary(&summary);
                ceremony = again;
            }
            Outcome::Abandoned(why) => anyhow::bail!("{why} {UNMADE}"),
        }
    }
}

/// `atomos admin add --recovery <name>`: the person `name`, who asked or
/// whose public key `key` is given, admitted by the project's recovery key --
/// typed in, or read from the file `--recovery-key-file` names -- where no
/// administrator is left to admit them; the vault, opened with the recovery
/// key, encrypted to theirs as well; and the use recorded under
/// `recovery.used`, signed by the key.
///
/// # Errors
///
/// A project with no recovery key, a key that is not its recovery key, who
/// `name` is as [`super::add`] says, a vault whose recipients differ from the
/// list, or a file that cannot be written.
pub(crate) fn admitted(
    project: &Path,
    name: &str,
    (key, fingerprints): (Option<&str>, &[String]),
    granting: super::Granting<'_>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    ready_to_use(asking)?;
    let rights = granting.grants()?;
    let display = project.display().to_string();
    let before = read(project)?;
    let Some(recovery) = &before.recovery else {
        anyhow::bail!(
            "{display} has no recovery key: `atomos key create recovery` makes one, while an \
             administrator is there to"
        );
    };
    let theirs = atomos_config::schema::recovery::read(&display, recovery)?;
    let original = crate::reading::hand_written(project)?;
    let (vouched, mail, source) = admittee(
        project,
        (&before, &original),
        name,
        (key, fingerprints, granting.mail),
        asking,
        output,
    )?;
    let entry = vouched.entry();
    let appointment = granting.appointment(&mail, rights);
    let Typed {
        key: recovery_key,
        corrected,
    } = typed(asking, (&recovery.scope.value, &theirs.key))?;
    // The vault's lock taken first: the register's checkpoint seed, where it
    // is made, is written through it too.
    let mut guard = vault::Guard::taken(project)?;
    // The register's grant, signed by the recovery key, judged and kept
    // pending before anything is written: one its rule refuses admits
    // nobody.
    let logging = crate::register::listing(
        &mut guard,
        recovery_key.key(),
        &crate::register::Change::Grant(&entry.key, &appointment.rights, entry.expires),
        output,
    )?;
    let admission = entry.admitted_by(recovery_key.key(), &appointment)?;
    let used = RecoveryUse {
        on: Day::today(),
        admitted: name.to_owned(),
        fingerprint: entry.key.fingerprint(),
        admission: admission.digest(),
    };
    let record = used.signed_with(&recovery_key)?.to_string();
    let changed = change::changed(
        &source,
        &[
            Change::Admitted {
                name,
                admission: Admission {
                    by: BY,
                    signature: &admission.to_string(),
                    appointment: Some(&appointment),
                },
            },
            Change::RecoveryUsed {
                used: &used,
                signature: &record,
            },
        ],
    )?;
    let mut opened = guard.opened_with(recovery_key.key())?;
    same_recipients(project, &opened, &recipients(project, &before)?)?;
    if appointment.rights.is_full() {
        opened.admit(&entry.key)?;
    }
    opened.anchored(&vault::anchor_for(project, &changed)?)?;
    crate::register::pended(logging.as_ref())?;
    together(
        project,
        (&original, changed),
        (&mut guard, &opened),
        ADMITTING,
    )?;
    crate::register::listed((&mut guard, &mut opened), logging, output)?;

    let mut summary = Summary::new("Administrator admitted by the recovery key");
    if let Some(paper) = corrected
        .as_ref()
        .and_then(|corrected| corrected_on_paper(corrected, output))
    {
        summary.row(["Paper", &paper]);
    }
    summary.row(["Name", name]);
    summary.row(["Fingerprint", &entry.key.fingerprint()]);
    summary.row(["Rights", &super::appointment::said(&appointment)]);
    summary.row([
        "Admitted by".to_owned(),
        format!("{RECOVERY}, {}", theirs.key.fingerprint()),
    ]);
    summary.row([
        "Vault".to_owned(),
        if appointment.rights.is_full() {
            format!("{}, encrypted to their key as well", guard.path().display())
        } else {
            format!("{}, not theirs: the owners' alone", guard.path().display())
        },
    ]);
    recorded_use(&mut summary, &used.on, &display, name);
    output.summary(&summary);
    Ok(())
}

/// The part of [`admitted`]'s summary that says where the use of the
/// recovery key on `on` is recorded, in the project `display`, and how
/// one who holds `full` -- `name` too -- confirms that `name` was admitted.
fn recorded_use(summary: &mut Summary, on: &impl std::fmt::Display, display: &str, name: &str) {
    summary.section("Recorded");
    summary.row([
        "Use".to_owned(),
        format!("on {on}, under recovery.used in {display}, signed by the recovery key"),
    ]);
    summary.row([
        "Said".to_owned(),
        format!(
            "by validate, build and test, until an administrator who holds `full` -- you too \
             -- confirms it: `atomos admin confirm {name} --because <why>`"
        ),
    ]);
}

/// The word of the recovery key's paper the reader corrected, said where
/// a person alone sees it: on the terminal standard output is, as secret
/// material is shown (CLI-044) -- and anywhere else by its place alone,
/// the row a summary then says of the paper.
pub(crate) fn corrected_on_paper(corrected: &Correction, output: &Output) -> Option<String> {
    if let Some(terminal) = output.terminal() {
        use std::fmt::Write as _;
        let mut disclosure = Disclosure::new("Recovery key read");
        // Room made once for the whole text: one that grows is moved, and
        // its old place freed with part of the word in it (decision 0156).
        let mut paper = String::with_capacity(corrected.word.len() + 64);
        // Written to a string, which takes whatever it is handed: it never
        // fails.
        let _ = write!(paper, "{corrected}");
        disclosure.row(["Paper".to_owned(), paper]);
        output.disclose(&disclosure, &terminal);
        return None;
    }
    Some(format!(
        "word {} is miscopied, and was read as the word it probably is: the word is shown on a \
         terminal alone -- correct your paper there",
        corrected.position
    ))
}

/// The recovery key made under the scope `scope`, whose project's file
/// lists `listed`: its words typed on the terminal, or read from the file
/// `--recovery-key-file` names -- standard input, for `-` -- and read and
/// verified by the recovery engine, the one word it corrected said with it.
///
/// # Errors
///
/// Words that cannot be had, or that are not the project's recovery key:
/// nothing is changed.
pub(crate) fn typed(asking: &Asking, (scope, listed): (&str, &PublicKey)) -> Result<Typed, Error> {
    ready_to_use(asking)?;
    let written = asking
        .recovery_key(vault::RECOVERY_KEY)
        .text()
        .context("asking for the recovery key")?;
    RecoveryKey::read(written.expose_secret(), scope, listed).context("reading the recovery key")
}

/// Before the first step of an act with the recovery key: that its words
/// can be had.
///
/// # Errors
///
/// They are to be typed with no terminal there, or under `--yes`; or
/// standard input is named for two secrets.
pub(crate) fn ready_to_use(asking: &Asking) -> Result<(), Error> {
    asking.before_opening(&[vault::Opening::RecoveryKey])
}

/// Refused where `file`, named to write the recovery key or its sheet to,
/// is there: nothing is written over, and nothing is made before that is
/// known.
///
/// # Errors
///
/// The file is there.
fn free(file: &Path) -> Result<(), Error> {
    if file.exists() {
        return Err(taken(file));
    }
    Ok(())
}

/// What a file named for a new key's words or sheet says where it is
/// there already.
fn taken(file: &Path) -> Error {
    anyhow::anyhow!(
        "{} is there already: the recovery key is written only to a file that is not, never \
         over one -- name another",
        file.display()
    )
}

/// `contents` written to `file`, new, with `mode`: never over one made
/// meanwhile.
///
/// # Errors
///
/// The file is there, or cannot be written.
fn kept_new(file: &Path, contents: &[u8], mode: u32) -> Result<(), Error> {
    let written = crate::material::keep_file(
        super::directory_of(file),
        &super::file_name(file),
        contents,
        mode,
    )?;
    anyhow::ensure!(
        written,
        "{} was made meanwhile: run this again, naming another file",
        file.display()
    );
    Ok(())
}

/// The project's file at `project` changed from `original` to `changed`,
/// and its vault to `sealed`, under the lock it was sealed in: each whole,
/// or both as they were.
///
/// # Errors
///
/// The project's file changed meanwhile, or a file that cannot be written
/// -- each with every file as it was.
fn put_in_place(
    project: &Path,
    (original, changed): (&str, String),
    sealed: &vault::Prepared<'_>,
) -> Result<(), Error> {
    let mut files = vec![Replacement {
        path: project.to_owned(),
        before: Some(original.to_owned()),
        after: Some(changed),
        mode: READABLE,
    }];
    files.extend(sealed.replacements());
    applied(&files, MAKING)
}

/// What the file of a new recovery key's words holds, where the key was
/// not made.
const HELD_KEY: &str = "a key the project does not name";

/// What the file of a new recovery key's emergency sheet holds, where the
/// key was not made.
const HELD_SHEET: &str = "the emergency sheet of a key that was not made";

/// `done`, and, where it failed, the file `file` written before it -- where
/// one was -- taken away again, as it holds `what`: no file holds a key the
/// project does not name, and none is left in the way of the next run.
///
/// # Errors
///
/// What failed, saying whether the file was taken away.
fn taken_back<T>(done: Result<T, Error>, (file, what): (Option<&Path>, &str)) -> Result<T, Error> {
    let Some(file) = file else {
        return done;
    };
    done.map_err(|error| match taken_away(file) {
        Ok(()) => error.context(format!(
            "{} was taken away again: it held {what}",
            file.display()
        )),
        Err(left) => error.context(format!(
            "and {} could not be taken away -- {}: it holds {what}; take it away",
            file.display(),
            atomos_error::said(left.as_ref())
        )),
    })
}

/// The key's `presentation` in `disclosure`: its title and language a row
/// each, then its nine rows in columns -- each word beside its position, as
/// the paper numbers it -- and its notice.
fn shown(disclosure: &mut Disclosure, presentation: &Presentation) {
    disclosure.row(["Key", presentation.title()]);
    disclosure.row(["", &presentation.language()]);
    disclosure.section(format!("The {} words", ROWS * ROW));
    let mut table = disclosure.table(["Place", "Word", "Place", "Word", "Place", "Word"]);
    for row in presentation.rows() {
        let [first, second, third] = row.map(|(position, cell)| {
            let word = match cell {
                Cell::Word(word) => word,
                Cell::Hidden | Cell::Blank => "",
            };
            (position.to_string(), word.to_owned())
        });
        table.row([first.0, first.1, second.0, second.1, third.0, third.1]);
    }
    disclosure.section("Notice");
    disclosure.line(presentation.notice());
}

/// The heading of what to do with a new key.
const KEEP_IT: &str = "Keep it";

/// What to do with the key, a row each -- `in_file` where its words were
/// written to a file rather than shown: on paper, kept apart, by the ways
/// its kind reaches paper, typed back before anything is made, used where
/// no administrator is left, and kept from every copy: what its words open
/// is read by whoever sees them, seen by nobody (attack-r61-1).
fn kept_safe(in_file: bool) -> Vec<[&'static str; 2]> {
    let mut rows = vec![[
        "Write it",
        if in_file {
            "by hand, from the file, word by word as numbered, on paper; keep the paper where a \
             safe keeps things, then take the file away, or keep it as safely: atomos keeps the \
             key nowhere else"
        } else {
            "by hand, word by word as numbered, on paper, and keep the paper where a safe keeps \
             things: it is shown once, and atomos keeps it nowhere, not in the vault, not in \
             the project"
        },
    ]];
    rows.push(["Where", atomos_status::card::KEPT_APART]);
    rows.extend(
        ProjectRecoveryKey::PRINTED
            .iter()
            .filter_map(|print| offered(*print))
            .map(|advice| ["On a sheet", advice]),
    );
    rows.push([
        "Then",
        if in_file {
            "type the 27 words back from the paper, once it is written: nothing is made until \
             they match"
        } else {
            "type the 27 words back below, from the paper: nothing is made until they match"
        },
    ]);
    rows.push([
        "Use it",
        "`atomos admin add --recovery <name>` admits an administrator with it when none is \
         left, and that is recorded and said; but its words open the project's vault, and with a \
         device's disk that device's vault and pools, offline and seen by nobody: never \
         photograph or scan the paper, and keep it in a sealed envelope whose seal you check",
    ]);
    rows
}

/// What the command line offers of `print`, a way the recovery key's kind
/// reaches paper: the emergency sheet; the words through a printer wait for
/// the secret job, which holds them in memory alone.
fn offered(print: Print) -> Option<&'static str> {
    match print {
        Print::BlankSheet => Some(
            "`--blank-sheet-output <file>`, given to the command that shows the words, writes \
             their emergency sheet before them, as PDF for any printer -- the project, the key's \
             27 numbered boxes, empty, and where the paper is kept -- and the cold-start card \
             after it; the words go in by hand, never through a printer, as its spool keeps what \
             it prints",
        ),
        Print::AttachedPrinter | Print::SecretJob => None,
    }
}

/// `source`, the project's file that reads as `read`, with what `whose`
/// signed of its recovery key signed again: by `by` with `key`, where they
/// removed `whose` -- the voucher and each replacement; their
/// confirmations are withdrawn with them, and the uses said again -- or
/// by `whose` themselves, their key renewed, every one of them and each
/// print of the emergency sheet they made that is taken as their old key
/// signed it -- one edited or written by hand in their name is left as it
/// is, still not taken. A print by one removed is left as it is, no longer
/// taken: they handled the paper, and the sheet is said outdated.
///
/// # Errors
///
/// A recovery key that does not read, a key that cannot sign, or a change
/// the file does not take.
pub(crate) fn vouched_again(
    source: String,
    (project, read): (&Path, &atomos_config::project::Project),
    whose: &str,
    (by, key): (&str, &PrivateKey),
) -> Result<String, Error> {
    use atomos_config::schema::recovery as schema;

    let Some(recovery) = &read.recovery else {
        return Ok(source);
    };
    let display = project.display().to_string();
    let made = if recovery.made.by.value == whose {
        let record = schema::read(&display, recovery)?;
        Some(record.made_by(key)?.to_string())
    } else {
        None
    };
    let statements = schema::rotations(&display, recovery)?;
    let mut rotations = Vec::new();
    for (index, (rotated, rotation)) in recovery.rotated.iter().zip(statements).enumerate() {
        if rotated.by.value == whose {
            rotations.push((index, rotation.signed_by(key)?.to_string()));
        }
    }
    let read_uses = schema::uses(&display, recovery)?;
    let mut confirmations = Vec::new();
    for (index, (used, (record, _))) in recovery.used.iter().zip(read_uses).enumerate() {
        let Some(confirmed) = used.confirmed.as_ref().filter(|it| it.by.value == whose) else {
            continue;
        };
        // Withdrawn with the one removed; signed anew by one renewed.
        let signature = if by == whose {
            let signed = Confirmation {
                used: record,
                because: confirmed.because.value.clone(),
            }
            .signed_by(key)?;
            Some(signed.to_string())
        } else {
            None
        };
        confirmations.push((index, signature));
    }
    // A print is signed anew by one renewed, where it is taken as their
    // old key signed it: a record edited or written by hand in their name
    // is left as it is, still said as not taken. One removed handled the
    // paper, and theirs is left to be said outdated.
    let mut prints = Vec::new();
    if by == whose {
        let theirs = recovery.printed.iter().enumerate();
        for (index, printed) in theirs.filter(|(_, printed)| printed.by.value == whose) {
            if let Some(record) = schema::taken(&display, printed, &read.administrators) {
                prints.push((index, record.signed_by(key)?.to_string()));
            }
        }
    }
    let mut changes: Vec<Change<'_>> = made
        .iter()
        .map(|signature| Change::RecoveryVouched { by, signature })
        .collect();
    changes.extend(
        rotations
            .iter()
            .map(|(index, signature)| Change::RotationVouched {
                index: *index,
                by,
                signature,
            }),
    );
    changes.extend(
        confirmations
            .iter()
            .map(|(index, signature)| match signature {
                Some(signature) => Change::ConfirmationSigned {
                    index: *index,
                    signature,
                },
                None => Change::ConfirmationWithdrawn { index: *index },
            }),
    );
    changes.extend(
        prints
            .iter()
            .map(|(index, signature)| Change::PrintVouched {
                index: *index,
                signature,
            }),
    );
    Ok(change::changed(&source, &changes)?)
}

/// `atomos admin confirm <name> --because <why>`: the oldest use of the
/// project's recovery key that admitted `name` and waits, confirmed by
/// the administrator at the keyboard -- one who holds `full`, `name` too
/// (decision 0418 item 4): no independence is asked -- signing the use and
/// `because`. Rehearsed, every check made by the public half of the key at
/// the keyboard, and nothing written or asked.
///
/// # Errors
///
/// A project with no recovery key, no use admitting `name` that waits, a
/// reason that is none or more than a line, a key of nobody who holds
/// `full`, or a file that cannot be written.
pub(crate) fn confirmed(
    project: &Path,
    (name, because): (&str, &str),
    performance: &Performance,
    output: &Output,
) -> Result<(), Error> {
    let display = project.display().to_string();
    let before = read(project)?;
    let Some(recovery) = &before.recovery else {
        anyhow::bail!("{display} has no recovery key, and no use of it to confirm");
    };
    anyhow::ensure!(
        !because.trim().is_empty() && !because.chars().any(char::is_control),
        "`--because` says, on one line, why the recovery key was used rightly"
    );
    let Some(index) = recovery
        .used
        .iter()
        .position(|used| used.admitted.value == name && used.confirmed.is_none())
    else {
        anyhow::bail!("no use of the recovery key that admitted {name:?} waits to be confirmed");
    };
    performance.before_opening(&[vault::Opening::AdministratorKey])?;
    let own = match performance {
        Performance::Rehearsed { .. } => None,
        Performance::Performed(asking) => {
            vault::asked_for_opening(asking)?;
            Some(vault::administrator_key(asking)?)
        }
    };
    let admin = match &own {
        Some(own) => acting(project, own)?,
        None => super::acting_rehearsed(project)?,
    };
    let (record, _) = atomos_config::schema::recovery::uses(&display, recovery)?.swap_remove(index);
    let used = format!(
        "on {}, admitting {name}, whose key is {}",
        record.on, record.fingerprint
    );
    let Some(own) = own else {
        let mut summary = Summary::new("Use of the recovery key would be confirmed");
        summary.row(["Use", &used]);
        summary.row(["By", &admin.name]);
        summary.row(["Because", because]);
        summary.row([
            "Asked when it runs",
            "the passphrase of your administrator key, which signs the use and the reason",
        ]);
        output.summary(&summary);
        return Ok(());
    };
    let signature = Confirmation {
        used: record.clone(),
        because: because.to_owned(),
    }
    .signed_by(&own)?;
    let original = crate::reading::hand_written(project)?;
    let changed = change::changed(
        &original,
        &[Change::UseConfirmed {
            index,
            by: &admin.name,
            because,
            signature: &signature.to_string(),
        }],
    )?;
    checked_write(project, &original, &changed)?;

    let mut summary = Summary::new("Use of the recovery key confirmed");
    summary.row(["Use", &used]);
    summary.row(["By", &admin.name]);
    summary.row(["Because", because]);
    summary.row([
        "Said",
        "no more by validate, build and test: your signature over the use and the reason stands \
         for it",
    ]);
    output.summary(&summary);
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_output::{Disclosure, Summary};
    use atomos_recovery::{Presentation, ProjectRecoveryKey};

    use super::{
        Escrowed, HELD_KEY, Replacing, kept_new, kept_safe, replacing, shown, still_opened,
        taken_back,
    };

    /// Verifies: REQ-CLI-207, REQ-VAULT-209, CLI-044. Technique: decision-table. Oracle: specification.
    /// Where a new recovery key's words go, for every rule of its table:
    /// standard output a terminal or not, `--recovery-key-output` left out,
    /// a free file, `-` or a file there, `--yes` or not -- 16 rules, each
    /// decided by [`super::verdict`] and by the requirements: written only
    /// to a terminal or to the file named (REQ-CLI-207), shown once on a
    /// terminal and never down a pipe (REQ-VAULT-209), never to a terminal
    /// under `--yes` (decision 0060 amended 2026-12-26), never to standard
    /// output or over a file (CLI-044, CLI-026). Where a pipe under `--yes`
    /// names no file, both refusals apply and either is right. Every
    /// condition turns a pair of rules.
    #[test]
    fn a_new_key_s_words_go_where_the_table_of_its_conditions_says() {
        use atomos_testkit::decision_table::{Condition, judge_by};

        use super::{Named, Refusal, Verdict};

        let conditions = [
            Condition {
                name: "standard output",
                levels: &["a terminal", "no terminal"],
            },
            Condition {
                name: "--recovery-key-output",
                levels: &["left out", "a free file", "-", "a file there"],
            },
            Condition {
                name: "--yes",
                levels: &["left out", "given"],
            },
        ];
        let judged = judge_by(
            &conditions,
            |rule| {
                let named = [
                    Named::Nothing,
                    Named::Free(()),
                    Named::StandardOutput,
                    Named::Taken(()),
                ][rule[1]];
                super::verdict((rule[0] == 0).then_some(()), named, rule[2] == 1)
            },
            |rule| {
                let (terminal, yes) = (rule[0] == 0, rule[2] == 1);
                match rule[1] {
                    // A file named that is free: written, a terminal or a
                    // script alike (REQ-CLI-207).
                    1 => vec![Verdict::Written(())],
                    // `-`: standard output, anywhere else (CLI-044).
                    2 => vec![Verdict::Refused(Refusal::StandardOutput)],
                    // Never over a file (CLI-026, REQ-VAULT-209).
                    3 => vec![Verdict::Refused(Refusal::Taken(()))],
                    // None named: shown on a terminal to a person alone;
                    // never down a pipe (REQ-VAULT-209), never to a script
                    // (decision 0060 amended 2026-12-26).
                    _ => {
                        let mut refusals = Vec::new();
                        if !terminal {
                            refusals.push(Verdict::Refused(Refusal::NoTerminal));
                        }
                        if yes {
                            refusals.push(Verdict::Refused(Refusal::UnderYes));
                        }
                        if refusals.is_empty() {
                            refusals.push(Verdict::Shown(()));
                        }
                        refusals
                    }
                }
            },
            |answered, allowed| allowed.contains(answered),
        )
        .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
        assert_eq!(judged.rules(), 16);
        if let Err(undecided) = judged.pairs() {
            panic!("{}", atomos_error::said(&undecided));
        }
    }

    /// Verifies: CLI-044, CLI-026 -- the recovery key's words go to a file
    /// named that is not there, never to `-`, standard output, never over a
    /// file, and never where its emergency sheet goes; with no file named,
    /// to a terminal alone. Technique: equivalence partition of
    /// `--recovery-key-output` and `--blank-sheet-output`. Oracle: the
    /// destination, and each refusal's text.
    #[test]
    fn a_new_key_s_words_go_to_a_free_file_and_never_to_standard_output() {
        use std::path::Path;

        // The test's standard output is no terminal.
        let output = atomos_output::Output::new(false);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let free = directory.path().join("recovery.txt");
        let sheet = directory.path().join("sheet.txt");
        let found = super::destination((Some(&free), Some(&sheet)), &output, false).expect("free");
        assert_eq!(found.file(), Some(free.as_path()));
        assert_eq!(found.sheet(), Some(sheet.as_path()));
        let said = |writing| {
            let refused = super::destination(writing, &output, false).expect_err("refused");
            atomos_error::said(refused.as_ref())
        };
        assert!(
            said((Some(Path::new("-")), None))
                .starts_with("--recovery-key-output - would write the recovery key's words"),
        );
        assert!(
            said((None, None)).starts_with("the recovery key's words are shown only on a terminal"),
        );
        assert!(
            said((Some(&free), Some(&free)))
                .starts_with("--recovery-key-output and --blank-sheet-output name one file"),
        );
        std::fs::write(&free, "there").expect("written");
        assert!(said((Some(&free), None)).ends_with("never over one -- name another"));
        assert!(said((None, Some(&free))).ends_with("never over one -- name another"));
        assert_eq!(std::fs::read_to_string(&free).expect("read"), "there");
    }

    #[test]
    fn a_key_file_is_never_written_over_and_taken_back_where_what_names_it_fails() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-recovery-taken-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = temporary.path().join("recovery.txt");
        taken_back(Ok(()), (Some(&file), HELD_KEY)).expect("nothing failed");
        // Where no file was written, what failed is said as it was.
        let error = taken_back::<()>(Err(anyhow::anyhow!("the disk is full")), (None, HELD_KEY))
            .expect_err("failed");
        assert_eq!(atomos_error::said(error.as_ref()), "the disk is full");
        std::fs::write(&file, "a key").expect("written");
        let error = taken_back::<()>(
            Err(anyhow::anyhow!("the disk is full")),
            (Some(&file), HELD_KEY),
        )
        .expect_err("failed");
        let said = atomos_error::said(error.as_ref());
        assert!(
            said.contains("was taken away again") && said.contains("the disk is full"),
            "{said}"
        );
        assert!(!file.exists());
        // A file made meanwhile is never written over.
        std::fs::write(&file, "another's").expect("written");
        let error = kept_new(&file, b"words", 0o600).expect_err("refused");
        assert!(
            error.to_string().contains("was made meanwhile"),
            "{}",
            atomos_error::said(error.as_ref())
        );
        assert_eq!(std::fs::read_to_string(&file).expect("there"), "another's");
        std::fs::remove_file(&file).expect("taken away");
        kept_new(&file, b"words", 0o600).expect("written");
        assert_eq!(std::fs::read_to_string(&file).expect("there"), "words");
        std::fs::remove_file(&file).expect("taken away");
        // A directory where the file was is not taken away, and is said.
        std::fs::create_dir(&file).expect("in the way");
        let error = taken_back::<()>(
            Err(anyhow::anyhow!("the disk is full")),
            (Some(&file), HELD_KEY),
        )
        .expect_err("failed");
        assert!(
            atomos_error::said(error.as_ref()).contains("could not be taken away"),
            "{}",
            atomos_error::said(error.as_ref())
        );
    }

    /// Technique: partition, the two questions a recovery key's words are
    /// asked by. Oracle: the review's finding (testbuiltimage review 2,
    /// finding 3) -- one way a command has a person's secret
    /// ([`crate::vault::Sources`]): each question asked through it, by its
    /// words, and read from where the command's sources say -- here the
    /// file `--recovery-key-file` names, never the test's standard input.
    /// Nothing in it reads as no recovery key; nothing typed back ends the
    /// ceremony, the key void.
    #[test]
    fn the_recovery_key_s_words_are_asked_the_one_way_a_secret_is() {
        use std::time::{Duration, Instant};

        use atomos_recovery::{Ceremony, Unrooted};
        use atomos_vault::administrator::PrivateKey;

        use crate::command_line::arguments::{RecoveryKeyReading, Unlocking};
        use crate::vault::Asking;
        use crate::vault::tests::a_project_s_vault;
        let (at, project, _, _) = a_project_s_vault();
        let nothing = at.path().join("nothing.txt");
        std::fs::write(&nothing, "").expect("an empty file");
        let reading = RecoveryKeyReading {
            recovery_key_file: Some(nothing.clone()),
        };
        let asking = Asking::new(true, &Unlocking::default()).reading(&reading);
        let output = atomos_output::Output::new(false);
        for question in [crate::vault::RECOVERY_KEY, super::TYPED_BACK] {
            let secret = asking.recovery_key(question);
            assert_eq!(secret.what(), question);
            assert_eq!(
                secret.source(),
                &atomos_tui::Source::File(nothing.clone()),
                "{question}"
            );
        }
        let listed = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a public key");
        let unread = super::typed(&asking, ("office", &listed))
            .map(|_| ())
            .expect_err("nothing in it");
        let said = atomos_error::said(unread.as_ref());
        assert!(said.starts_with("reading the recovery key"), "{said}");
        let before = super::read(&project).expect("the project");
        let first = Unrooted::of(&super::Recorded::of(&before)).expect("no recovery key yet");
        let mut ceremony = Ceremony::begin(&first, super::WORDS).expect("begun");
        ceremony.show(Duration::ZERO);
        let unmade = super::typed_back(ceremony, &Instant::now(), (&asking, &output))
            .map(|_| ())
            .expect_err("nothing typed back");
        let said = atomos_error::said(unmade.as_ref());
        assert!(said.starts_with("nothing was typed back"), "{said}");
    }

    #[test]
    fn the_words_are_shown_a_cell_each_beside_their_positions() {
        // The blank sheet's boxes stand where words would: the layout is
        // the same, and no word is needed to hold it to.
        let sheet = Presentation::blank_sheet::<ProjectRecoveryKey>("office", super::WORDS)
            .expect("every kind has a blank sheet");
        let mut disclosure = Disclosure::new("Recovery key to write down");
        shown(&mut disclosure, &sheet);
        let mut expected = Summary::new("Recovery key to write down");
        expected.row(["Key", sheet.title()]);
        expected.row(["", &sheet.language()]);
        expected.section("The 27 words");
        let mut table = expected.table(["Place", "Word", "Place", "Word", "Place", "Word"]);
        for row in 0..9 {
            let first = row * 3 + 1;
            table.row([
                first.to_string(),
                String::new(),
                (first + 1).to_string(),
                String::new(),
                (first + 2).to_string(),
                String::new(),
            ]);
        }
        expected.section("Notice");
        expected.line(sheet.notice());
        assert!(disclosure.laid_as(&expected), "laid out as {expected}");
    }

    /// Verifies: REQ-STATUS-35. Technique: partition. Oracle: specification.
    #[test]
    fn the_advice_keeps_the_paper_apart_offers_the_emergency_sheet_and_asks_for_the_words_back() {
        for in_file in [false, true] {
            let mut summary = Summary::new("advice");
            summary.section("Keep it");
            for row in kept_safe(in_file) {
                summary.row(row);
            }
            let mut expected = Summary::new("advice");
            expected.section("Keep it");
            expected.row([
                "Write it",
                if in_file {
                    "by hand, from the file, word by word as numbered, on paper; keep the paper \
                     where a safe keeps things, then take the file away, or keep it as safely: \
                     atomos keeps the key nowhere else"
                } else {
                    "by hand, word by word as numbered, on paper, and keep the paper where a safe \
                     keeps things: it is shown once, and atomos keeps it nowhere, not in the \
                     vault, not in the project"
                },
            ]);
            expected.row([
                "Where",
                "Keep the paper in the business, apart from every administrator's computer -- a \
                 bag that carries the computer and the paper together gives a thief as much of \
                 the project as its administrator has -- and apart from any access to the \
                 project's copies outside its sites; keep the paper and that access where a fire \
                 at the site reaches neither. Whoever holds the paper holds the project.",
            ]);
            expected.row([
                "On a sheet",
                "`--blank-sheet-output <file>`, given to the command that shows the words, \
                 writes their emergency sheet before them, as PDF for any printer -- the project, \
                 the key's 27 numbered boxes, empty, and where the paper is kept -- and the \
                 cold-start card after it; the words go in by hand, never through a printer, as \
                 its spool keeps what it prints",
            ]);
            expected.row([
                "Then",
                if in_file {
                    "type the 27 words back from the paper, once it is written: nothing is made \
                     until they match"
                } else {
                    "type the 27 words back below, from the paper: nothing is made until they \
                     match"
                },
            ]);
            expected.row([
                "Use it",
                "`atomos admin add --recovery <name>` admits an administrator with it when none \
                 is left, and that is recorded and said; but its words open the project's vault, \
                 and with a device's disk that device's vault and pools, offline and seen by \
                 nobody: never photograph or scan the paper, and keep it in a sealed envelope \
                 whose seal you check",
            ]);
            assert_eq!(summary, expected);
        }
    }

    /// Verifies: REQ-STATUS-39. Technique: partition. Oracle: specification.
    #[test]
    fn every_command_that_shows_the_words_says_its_paper_is_the_emergency_sheet() {
        // Each command that shows a recovery key's words (`key create` and
        // `key rotate` for `recovery`) asked for the help of its
        // `--blank-sheet-output`. Oracle: the paper as the emergency sheet
        // writes it -- the emergency sheet and the cold-start card, as PDF,
        // the words written in by hand -- held by hand, and no word of the
        // sheet of boxes alone it was before.
        use clap::CommandFactory as _;

        let grammar = crate::command_line::arguments::Cli::command();
        for path in [
            &["init"][..],
            &["key", "create"],
            &["key", "rotate"],
            &["admin", "remove"],
        ] {
            let command = path
                .iter()
                .try_fold(&grammar, |command, word| command.find_subcommand(word))
                .expect("the command is there");
            let help = command
                .get_arguments()
                .find(|argument| argument.get_long() == Some("blank-sheet-output"))
                .and_then(clap::Arg::get_help)
                .map(ToString::to_string)
                .expect("the command has --blank-sheet-output and its help");
            for said in ["emergency sheet", "PDF", "cold-start card", "by hand"] {
                assert!(help.contains(said), "{path:?}: {help}");
            }
            assert!(!help.contains("its title and"), "{path:?}: {help}");
        }
    }

    /// What the old paper still opens after a replacement, said of the
    /// devices `which`.
    fn still(which: &str) -> String {
        format!(
            "the unlock key of {which}, escrowed to the old key on the ESPs of each device \
             installed from an image built while it was the project's: with a device's disk or a \
             copy of its ESP, the old paper opens that device's vault and pools until its escrow \
             is renewed, and an older copy of an ESP whatever is renewed"
        )
    }

    #[test]
    fn a_replacement_names_each_device_whose_key_the_old_paper_still_opens() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-recovery-escrowed-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let project = at.join("atomos.project.yaml");
        std::fs::write(
            &project,
            "name: office\nmachines:\n  - name: gw\n    instances: one\n  - name: files\n    \
             instances: one\n  - name: printer\n    instances: one\n  - name: desk\n    \
             instances: many\n",
        )
        .expect("a project");
        // Two single machines with a vault, each opened its own way, for
        // the encrypted pool that needs it; one with none, which has no
        // device key to escrow; and a class.
        let pool = "pools:\n  - name: data\n    disks: 1\n    encrypted: true\n    datasets:\n      \
                    - name: srv\n        path: /srv\n";
        for (machine, file) in [
            ("gw", format!("vault:\n  unlock: passphrase\n{pool}")),
            (
                "files",
                format!("target: installation\nvault:\n  unlock: tpm\n{pool}"),
            ),
            ("printer", "# nothing of its own\n".to_owned()),
            (
                "desk",
                format!("target: installation\nvault:\n  unlock: tpm\n{pool}"),
            ),
        ] {
            std::fs::write(at.join(format!("{machine}.atomos.yaml")), file).expect("a machine");
        }
        // Its choices not written yet, its machines do not read: every
        // device of it is said, with why -- the same reason the rotations
        // carry, as both come of one reading.
        let Replacing {
            rotations: super::Rotations::Unread(why),
            escrowed: unread,
        } = replacing(&project)
        else {
            panic!("machines that do not read");
        };
        assert!(why.contains("is not written"), "{why}");
        assert_eq!(unread, Escrowed::Unread(why.clone()));
        assert_eq!(
            still_opened(&unread),
            still(&format!(
                "every device of the project, whose machines do not read ({why})"
            ))
        );
        atomos_config::recommended::write(at).expect("its choices written");
        let Replacing {
            rotations: super::Rotations::Read(_),
            escrowed: read,
        } = replacing(&project)
        else {
            panic!("its machines read");
        };
        assert_eq!(
            read,
            Escrowed::Read {
                named: vec!["gw".to_owned(), "files".to_owned()],
                classes: vec!["desk".to_owned()],
            }
        );
        // Each named, the class as a class, and every device of a machine
        // no longer listed with a vault, which no list names.
        assert_eq!(
            still_opened(&read),
            still(
                "gw, files, every device of the class desk and every device installed from a \
                 machine the project no longer lists with a vault"
            )
        );
        let one = Escrowed::Read {
            named: vec!["gw".to_owned()],
            classes: Vec::new(),
        };
        assert_eq!(
            still_opened(&one),
            still(
                "gw and every device installed from a machine the project no longer lists with \
                 a vault"
            )
        );
        // None listed with a vault now: the devices installed before are
        // still said, never none.
        let none = Escrowed::Read {
            named: Vec::new(),
            classes: Vec::new(),
        };
        assert_eq!(
            still_opened(&none),
            still(
                "every device installed from a machine the project no longer lists with a vault \
                 (none it lists keeps one now)"
            )
        );
    }
}
