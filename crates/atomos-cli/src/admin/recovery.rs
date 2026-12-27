// SPDX-License-Identifier: Apache-2.0

//! The project's one recovery key (Q-384): `atomos init` makes it, `atomos
//! admin recovery-key` makes it for a project that has none, and replaces it
//! with `--rotate`; `atomos admin add --recovery` admits an administrator
//! with it, where no administrator is left to.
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
//! with every administrator gone. Every use of it is recorded under
//! `recovery.used`, signed by the key, and said by `validate`, `build` and
//! `test` until another administrator acknowledges it, signing the use and
//! the reason.
//!
//! The block is changed by the configuration editor, as the
//! administrators' list is ([`super`]): what is written around it stays as
//! it was.

use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context as _, Error};
use atomos_config::edit::{Operation, Path as At, Replacement, Scalar, Value};
use atomos_output::{Disclosure, Output, Summary};
use atomos_recovery::{
    Administrator, Cell, Ceremony, Committed, Confirmed, Correction, Event, Kind as _, Language,
    Ledger, Outcome, Presentation, Print, ProjectRecoveryKey, ROW, ROWS, Surface, Unrooted,
};
use atomos_vault::administrator::{
    Acknowledgement, PrivateKey, PublicKey, Recovery, RecoveryKey, RecoveryUse, Rotation, Typed,
    covered,
};
use atomos_vault::project;

use super::{
    ADMITTING, PRIVATE, READABLE, RECOVERY, Undoing, acting, admitted_in, admittee, appended,
    applied, armoured, armoured_text, checked_write, document, put, read, readable, recipients_of,
    rotation, same_recipients, set, taken_away, today, together,
};
use crate::vault::{self, Asking};

/// The question a new recovery key is confirmed with: its words, typed back
/// from the paper they were written on.
pub(crate) const TYPED_BACK: &str = "the recovery key's 27 words, typed back from your paper";

/// Where a new recovery key's words go, found before a command's first step
/// (CLI-044): what atomos made and keeps nowhere reaches a terminal or a file
/// named for it, never a pipe, a redirect or a log.
#[derive(Debug)]
pub(crate) enum Destination {
    /// Shown on the terminal standard output is.
    Shown(atomos_output::Terminal),
    /// Written to the file `--recovery-key-output` names, which is not there.
    Written(PathBuf),
}

impl Destination {
    /// The file the words are written to, where they are.
    fn file(&self) -> Option<&Path> {
        match self {
            Self::Shown(_) => None,
            Self::Written(file) => Some(file),
        }
    }
}

/// Where a new recovery key's words go: the file `file` names, which must
/// not be there, or the terminal standard output is.
///
/// # Errors
///
/// A file named that is there, `-` -- standard output, which the words
/// never go to (CLI-026, CLI-044) -- or neither a file named nor a terminal:
/// nothing is made.
pub(crate) fn destination(file: Option<&Path>, output: &Output) -> Result<Destination, Error> {
    if let Some(file) = file {
        anyhow::ensure!(
            file != Path::new("-"),
            "--recovery-key-output - would write the recovery key's words to standard output, \
             which they never go to: name a file, or leave the flag out to see them on the \
             terminal. Nothing was made"
        );
        free(file)?;
        return Ok(Destination::Written(file.to_owned()));
    }
    output.terminal().map(Destination::Shown).context(
        "the recovery key's words are shown only on a terminal, and standard output is none: \
         name a file for them with --recovery-key-output <PATH>. Nothing was made",
    )
}

/// Before the first step of a command that makes a key: where its words go,
/// and that they can be typed back -- with the secrets `besides` the command
/// needs (CLI-044, CLI-026).
///
/// # Errors
///
/// As [`destination`], and a secret that cannot be had.
pub(crate) fn ready_to_make(
    file: Option<&Path>,
    besides: &[&atomos_tui::Secret],
    (asking, output): (&Asking, &Output),
) -> Result<Destination, Error> {
    let destination = destination(file, output)?;
    let typed_back = asking.recovery_key(TYPED_BACK);
    let needed: Vec<&atomos_tui::Secret> = besides
        .iter()
        .copied()
        .chain(std::iter::once(&typed_back))
        .collect();
    asking.ready(&needed)?;
    Ok(destination)
}

/// What a ceremony that ended without its key says of the project.
const UNMADE: &str = "Nothing was made: the project and its vault are as they were.";

/// The language the recovery key's words are written in: the command
/// line's, English (CONTRIBUTING §1).
const WORDS: Language = Language::English;

/// What `admitted.by` says of an admission the recovery key made.
const BY: &str = atomos_config::schema::recovery::BY;

/// What a recovery key made, or replaced, says where its files fail.
const MAKING: Undoing = Undoing {
    nothing: "no recovery key was made",
    again: "put the project's file and its vault back from the repository, take the key file \
            away, and run it again",
};

/// `atomos admin recovery-key`: a recovery key for the project whose file
/// is `project`, which has none -- vouched for by the administrator
/// at the keyboard, the vault encrypted to it as well, once its words are
/// shown -- or written to `file` where one is named -- and typed back from
/// the paper.
///
/// # Errors
///
/// A project that has one, a file named that is there, an administrator who
/// is none or whose key has expired, a vault whose recipients differ from
/// the list, words not typed back, or a file that cannot be written.
pub(crate) fn made(
    project: &Path,
    file: Option<&Path>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let destination = ready_to_make(
        file,
        &[&asking.passphrase(vault::KEY_PASSPHRASE)],
        (asking, output),
    )?;
    vault::asked_for_opening(asking)?;
    let own = vault::administrator_key(asking)?;
    made_with(project, &own, &destination, (asking, output))
}

/// [`made`], with the administrator's key open already: what `atomos init`
/// asks once, for the project and its first administrator.
///
/// # Errors
///
/// As [`made`].
pub(crate) fn made_with(
    project: &Path,
    own: &PrivateKey,
    destination: &Destination,
    (asking, output): (&Asking, &Output),
) -> Result<(), Error> {
    let display = project.display().to_string();
    let before = read(project)?;
    let mut recorded = Recorded::of(&before);
    let Some(first) = Unrooted::of(&recorded) else {
        let made = before
            .recovery
            .as_ref()
            .map_or("", |recovery| recovery.created.value.as_str());
        anyhow::bail!(
            "{display} has a recovery key already, made {made}: `atomos admin recovery-key \
             --rotate` replaces it"
        );
    };
    let admin = acting(project, own)?;
    // What would refuse the key is found before its words are shown, so
    // that nobody writes a paper for nothing.
    let listed = recipients_of(project, &before)?;
    same_recipients(project, &vault::opened_with(project, own)?, &listed)?;
    let ceremony = Ceremony::begin(&first, WORDS).context("making the recovery key")?;
    let scope = before.name.value.clone();
    let (committed, event) = written_down(ceremony, (&scope, destination), (asking, output))?;
    let done = (|| {
        let key = RecoveryKey::committed(&committed, &scope)?;
        let record = Recovery {
            key: key.public()?,
            created: today(),
            scope: scope.clone(),
        };
        let signature = record.made_by(own)?.to_string();
        let original = crate::reading::hand_written(project)?;
        let changed = with_block(&original, &record, &admin.name, &signature)?;
        let path = vault::beside(project);
        let _lock = vault::locked(&path, vault::LOCK_WAIT)?;
        let mut opened = vault::opened_with(project, own)?;
        same_recipients(project, &opened, &recipients_of(project, &before)?)?;
        readable(project, &changed)?;
        opened.admit(&record.key)?;
        opened.anchored(&vault::anchor_for(project, &changed)?)?;
        let sealed = opened.written().context("sealing the vault")?;
        project::Vault::open(&sealed, key.key()).context("opening the vault with the new key")?;
        put_in_place(project, (&original, changed), (&path, sealed))?;
        Ok((record, path))
    })();
    let (record, path) = taken_back(done, destination.file())?;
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
    Ok(())
}

/// `atomos admin recovery-key --rotate`: the project's recovery key replaced
/// by a new one, vouched for by the administrator at the keyboard; the old
/// one kept under `rotated` with the day and who replaced it, so that what it
/// signed before is still read; the vault encrypted anew, to a new key of
/// its own, for the administrators and the new key -- what a copy of the old
/// key opens stops at today. Shown, or written to `file`, and typed back
/// from the paper before anything is changed.
///
/// # Errors
///
/// A project with no recovery key, a file named that is there, an
/// administrator who is none or whose key has expired, a vault whose
/// recipients differ from the list, words not typed back, or a file that
/// cannot be written.
pub(crate) fn rotated(
    project: &Path,
    file: Option<&Path>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    replaceable(project)?;
    let destination = ready_to_make(
        file,
        &[&asking.passphrase(vault::KEY_PASSPHRASE)],
        (asking, output),
    )?;
    vault::asked_for_opening(asking)?;
    let own = vault::administrator_key(asking)?;
    rotated_with(project, &own, &destination, (asking, output))
}

/// The project whose file is `project`, read, and its recovery key: refused
/// where it has none to replace.
///
/// # Errors
///
/// As said, or a project that does not read.
pub(crate) fn replaceable(
    project: &Path,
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
            "{} has no recovery key to replace: `atomos admin recovery-key` makes one",
            project.display()
        )
    })?;
    Ok((before, recovery))
}

/// [`rotated`], with the administrator's key open already: what `atomos
/// admin remove --rotate-recovery` does before it removes.
///
/// # Errors
///
/// As [`rotated`].
pub(crate) fn rotated_with(
    project: &Path,
    own: &PrivateKey,
    destination: &Destination,
    (asking, output): (&Asking, &Output),
) -> Result<(), Error> {
    let display = project.display().to_string();
    let (before, recovery) = replaceable(project)?;
    let recovery = &recovery;
    let mut recorded = Recorded::of(&before);
    let admin = acting(project, own)?;
    let old = atomos_config::schema::recovery::read(&display, recovery)?;
    let listed = recipients_of(project, &before)?;
    same_recipients(project, &vault::opened_with(project, own)?, &listed)?;
    let authority = Administrator::signed(&own.public()?.fingerprint());
    let ceremony = Ceremony::replace(&authority, WORDS).context("making the recovery key")?;
    let scope = before.name.value.clone();
    let (committed, event) = written_down(ceremony, (&scope, destination), (asking, output))?;
    let done = (|| {
        let key = RecoveryKey::committed(&committed, &scope)?;
        let record = Recovery {
            key: key.public()?,
            created: today(),
            scope: scope.clone(),
        };
        let signature = record.made_by(own)?.to_string();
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
        let changed = rotated_in(
            &original,
            &old,
            (&admin.name, &record),
            (&signature, read_uses.len(), &linked),
        )?;
        let path = vault::beside(project);
        let _lock = vault::locked(&path, vault::LOCK_WAIT)?;
        let opened = vault::opened_with(project, own)?;
        let listed = recipients_of(project, &before)?;
        same_recipients(project, &opened, &listed)?;
        readable(project, &changed)?;
        let keys: Vec<PublicKey> = listed
            .into_iter()
            .map(|each| {
                if each.key == old.key {
                    record.key.clone()
                } else {
                    each.key
                }
            })
            .collect();
        let mut rekeyed = opened.rekeyed(&keys)?;
        rekeyed.anchored(&vault::anchor_for(project, &changed)?)?;
        let sealed = rekeyed.written().context("sealing the vault")?;
        for opener in [own, key.key()] {
            let again = project::Vault::open(&sealed, opener)
                .context("opening the vault encrypted anew")?;
            super::renew::alike(&opened, &again)?;
        }
        let held: Vec<(String, bool)> = rekeyed
            .names()
            .map(|entry| (entry.to_owned(), rekeyed.is_generated(entry)))
            .collect();
        put_in_place(project, (&original, changed), (&path, sealed))?;
        Ok((record, path, held))
    })();
    let (record, path, held) = taken_back(done, destination.file())?;
    recorded.record(event);

    let mut summary = Summary::new("Recovery key replaced");
    summary.row(["Fingerprint", &record.key.fingerprint()]);
    summary.row(["Scope", &record.scope]);
    summary.row([
        "Replaced",
        &format!(
            "{}, made {}: it opens nothing written from now, and admits nobody",
            old.key.fingerprint(),
            old.created
        ),
    ]);
    summary.row(["Made by", &admin.name]);
    summary.row([
        "Vault",
        &format!(
            "{}, encrypted anew, to the new key in place of the old",
            path.display()
        ),
    ]);
    summary.row(["Recorded", &recorded.said()]);
    summary.section("To rotate, where the old key may have been seen");
    if held.is_empty() {
        summary.row(["", "nothing: the vault holds no entry"]);
    }
    for (entry, generated) in held {
        summary.row([entry.clone(), rotation(&entry, generated)]);
    }
    output.summary(&summary);
    Ok(())
}

/// `atomos admin recovery-key --blank-sheet <file>`: the blank sheet of the
/// project's recovery key written to `file`, which must not be there: its
/// title, the language and 27 numbered boxes, and no word -- a page any
/// printer may print, the words then written in by hand.
///
/// # Errors
///
/// A project that does not read, a file that is there, or one that cannot
/// be written.
pub(crate) fn blank_sheet(project: &Path, file: &Path, output: &Output) -> Result<(), Error> {
    let before = read(project)?;
    let name = before
        .recovery
        .as_ref()
        .map_or(before.name.value.as_str(), |recovery| {
            recovery.scope.value.as_str()
        });
    let sheet = Presentation::blank_sheet::<ProjectRecoveryKey>(name, WORDS)?;
    free(file)?;
    kept_new(file, sheet.text().expose_secret(), READABLE)?;
    let mut summary = Summary::new("Blank sheet written");
    summary.row(["Written to", &file.display().to_string()]);
    summary.row([
        "Print it",
        "on any printer: it holds the key's title and 27 numbered boxes, and no word -- write \
         the words in by hand as they are shown",
    ]);
    output.summary(&summary);
    Ok(())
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
    let written = match destination {
        Destination::Written(file) => {
            let presentation = ceremony.presentation(Surface::File, name)?;
            kept_new(file, presentation.rows_text().expose_secret(), 0o600)?;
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
            Some(file.as_path())
        }
        Destination::Shown(terminal) => {
            let mut disclosure = Disclosure::new(TO_WRITE_DOWN);
            disclosed(
                &mut disclosure,
                shown(&ceremony.presentation(Surface::Terminal, name)?),
            );
            disclosure.section(KEEP_IT);
            for row in kept_safe(false) {
                disclosure.row(row);
            }
            output.disclose(&disclosure, terminal);
            None
        }
    };
    let typed = not_read_back_from_itself(written, asking)
        .and_then(|()| typed_back(ceremony, &started, (asking, output)));
    let confirmed = taken_back(typed, destination.file())?;
    Ok(confirmed.commit())
}

/// What a file is, whatever names it: its device and its inode, a link
/// followed.
fn identity(file: &Path) -> Result<(u64, u64), std::io::Error> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(file).map(|found| (found.dev(), found.ino()))
}

/// Before a person's new key is read back from a file: that the file is
/// not the one its words were written to, `written`, by what it is -- that
/// file under another name, or a link to it, too -- which matches itself
/// and proves no paper (decision 0060, amended 2026-12-26). A script's run,
/// under `--yes`, reads the words back from where it wrote them.
///
/// # Errors
///
/// The file named to read them back from is the one they were written to.
fn not_read_back_from_itself(written: Option<&Path>, asking: &Asking) -> Result<(), Error> {
    let given = asking.recovery_key(TYPED_BACK);
    // One that cannot be read is no other file: reading it says why.
    if let (Some(written), false, atomos_tui::Source::File(read)) =
        (written, asking.yes(), given.source())
        && let (Ok(written), Ok(found)) = (identity(written), identity(read))
    {
        anyhow::ensure!(
            found != written,
            "{} {} is the file the words were just written to, which matches \
             itself and proves no paper: the key is void -- type the 27 words back from the paper \
             you wrote them on. {UNMADE}",
            vault::RECOVERY_KEY_FILE,
            read.display()
        );
    }
    Ok(())
}

/// The words of `ceremony`, written, typed back from the paper -- asked
/// again after a mistake, which names its place and not its word -- until
/// they match, or the ceremony ends.
///
/// # Errors
///
/// Nothing typed, three wrong, or ten minutes without input: the key is
/// void, and nothing was made.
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
/// typed in, or read from `file` -- where no administrator is left to admit
/// them; the vault, opened with the recovery key, encrypted to theirs as
/// well; and the use recorded under `recovery.used`, signed by the key.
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
            "{display} has no recovery key: `atomos admin recovery-key` makes one, while an \
             administrator is there to"
        );
    };
    let theirs = atomos_config::schema::recovery::read(&display, recovery)?;
    let original = crate::reading::hand_written(project)?;
    let (entry, mail, source) = admittee(
        project,
        (&before, &original),
        name,
        (key, fingerprints, granting.mail),
        asking,
        output,
    )?;
    let appointment = granting.appointment(&mail, rights);
    let Typed {
        key: recovery_key,
        corrected,
    } = typed(asking, (&recovery.scope.value, &theirs.key))?;
    let admission = entry.admitted_by(recovery_key.key(), &appointment)?;
    let mut changed = admitted_in(
        &source,
        name,
        (BY, &admission.to_string()),
        Some(&appointment),
    )?;
    let used = RecoveryUse {
        on: today(),
        admitted: name.to_owned(),
        fingerprint: entry.key.fingerprint(),
        admission: admission.digest(),
    };
    let record = used.signed_with(&recovery_key)?.to_string();
    changed = used_in(&changed, &used, &record)?;
    let path = vault::beside(project);
    let _lock = vault::locked(&path, vault::LOCK_WAIT)?;
    let mut opened = vault::opened_with(project, recovery_key.key())?;
    same_recipients(project, &opened, &recipients_of(project, &before)?)?;
    if appointment.rights.is_full() {
        opened.admit(&entry.key)?;
    }
    opened.anchored(&vault::anchor_for(project, &changed)?)?;
    together(project, (&original, changed), (&path, &opened), ADMITTING)?;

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
            format!("{}, encrypted to their key as well", path.display())
        } else {
            format!("{}, not theirs: the owners' alone", path.display())
        },
    ]);
    summary.section("Recorded");
    summary.row([
        "Use".to_owned(),
        format!(
            "on {}, under recovery.used in {display}, signed by the recovery key",
            used.on
        ),
    ]);
    summary.row([
        "Said".to_owned(),
        format!(
            "by validate, build and test, until another administrator acknowledges it: `atomos \
             admin recovery-key --acknowledge {name} --because <why>`"
        ),
    ]);
    output.summary(&summary);
    Ok(())
}

/// The word of the recovery key's paper the reader corrected, said where
/// a person alone sees it: on the terminal standard output is, as secret
/// material is shown (CLI-044) -- and anywhere else by its place alone,
/// the row a summary then says of the paper.
pub(crate) fn corrected_on_paper(corrected: &Correction, output: &Output) -> Option<String> {
    if let Some(terminal) = output.terminal() {
        let mut disclosure = Disclosure::new("Recovery key read");
        disclosure.row(["Paper".to_owned(), corrected.to_string()]);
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
    asking.ready(&[&asking.recovery_key(vault::RECOVERY_KEY)])
}

/// Refused where `file`, named to write the recovery key to, is there:
/// nothing is written over, and nothing is made before that is known.
///
/// # Errors
///
/// The file is there.
fn free(file: &Path) -> Result<(), Error> {
    anyhow::ensure!(
        !file.exists(),
        "{} is there already: the recovery key is written only to a file that is not, never \
         over one -- name another",
        file.display()
    );
    Ok(())
}

/// `text` written to `file`, new, with `mode`: never over one made
/// meanwhile.
///
/// # Errors
///
/// The file is there, or cannot be written.
fn kept_new(file: &Path, text: &str, mode: u32) -> Result<(), Error> {
    let written = crate::material::keep_file(
        super::directory_of(file),
        &super::file_name(file),
        text,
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
/// and its vault at `path` to `sealed`: each whole, or both as they were.
///
/// # Errors
///
/// The project's file changed meanwhile, or a file that cannot be written
/// -- each with every file as it was.
fn put_in_place(
    project: &Path,
    (original, changed): (&str, String),
    (path, sealed): (&Path, String),
) -> Result<(), Error> {
    let files = [
        Replacement {
            path: project.to_owned(),
            before: Some(original.to_owned()),
            after: Some(changed),
            mode: READABLE,
        },
        Replacement::of(path, Some(sealed), PRIVATE)?,
    ];
    applied(&files, MAKING)
}

/// `done`, and, where it failed, the key `file` written before it -- where
/// one was -- taken away again, so that no file holds a key the project
/// does not name.
///
/// # Errors
///
/// What failed, saying whether the file was taken away.
fn taken_back<T>(done: Result<T, Error>, file: Option<&Path>) -> Result<T, Error> {
    let Some(file) = file else {
        return done;
    };
    done.map_err(|error| match taken_away(file) {
        Ok(()) => error.context(format!(
            "{} was taken away again: it held a key the project does not name",
            file.display()
        )),
        Err(left) => error.context(format!(
            "and {} could not be taken away -- {}: it holds a key the project does not name; \
             take it away",
            file.display(),
            atomos_error::said(left.as_ref())
        )),
    })
}

/// A line of a box: a row of cells, or a section's heading.
enum Laid {
    /// A row, its cells left to right.
    Row(Vec<String>),
    /// A section, under its heading.
    Section(String),
}

/// The key's `presentation`, as the box lays it out: its title and language
/// a row each, then its nine rows in columns -- each word beside its
/// position, as the paper numbers it -- and its notice.
fn shown(presentation: &Presentation) -> Vec<Laid> {
    let mut laid = vec![
        Laid::Row(vec!["Key".to_owned(), presentation.title().to_owned()]),
        Laid::Row(vec![String::new(), presentation.language()]),
        Laid::Section(format!("The {} words", ROWS * ROW)),
    ];
    for row in presentation.rows() {
        laid.push(Laid::Row(
            row.iter()
                .flat_map(|(position, cell)| {
                    let word = match cell {
                        Cell::Word(word) => word,
                        Cell::Hidden | Cell::Blank => "",
                    };
                    [position.to_string(), word.to_owned()]
                })
                .collect(),
        ));
    }
    laid.push(Laid::Section("Notice".to_owned()));
    laid.push(Laid::Row(vec![presentation.notice().to_owned()]));
    laid
}

/// `laid` in `disclosure`, line by line.
fn disclosed(disclosure: &mut Disclosure, laid: Vec<Laid>) {
    for line in laid {
        match line {
            Laid::Row(cells) => disclosure.row(cells),
            Laid::Section(heading) => disclosure.section(heading),
        };
    }
}

/// The heading of what to do with a new key.
const KEEP_IT: &str = "Keep it";

/// What to do with the key, a row each -- `in_file` where its words were
/// written to a file rather than shown: on paper, by the ways its kind
/// reaches paper, typed back before anything is made, and used where no
/// administrator is left.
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
         left; every use is recorded and said",
    ]);
    rows
}

/// What the command line offers of `print`, a way the recovery key's kind
/// reaches paper: the blank sheet; the words through a printer wait for the
/// secret job, which holds them in memory alone.
fn offered(print: Print) -> Option<&'static str> {
    match print {
        Print::BlankSheet => Some(
            "`atomos admin recovery-key --blank-sheet <file>` writes its blank sheet -- the \
             title and 27 numbered boxes, no word -- for any printer; the words go in by hand, \
             never through a printer, as its spool keeps what it prints",
        ),
        Print::AttachedPrinter | Print::SecretJob => None,
    }
}

/// The keys of the recovery key's block, in the order the reference writes
/// them.
const BLOCK: [&str; 6] = ["key", "created", "scope", "made", "used", "rotated"];

/// The keys of a use of the recovery key, in the order the reference writes
/// them.
const USE: [&str; 6] = [
    "on",
    "admitted",
    "fingerprint",
    "admission",
    "signature",
    "acknowledged",
];

/// The recovery key's block, said where `document` has none.
fn block(document: &atomos_config::edit::Document) -> Result<At, Error> {
    let block = At::root().key("recovery");
    anyhow::ensure!(
        document.contains(&block),
        "the project's file has no recovery key"
    );
    Ok(block)
}

/// Who vouched for a recovery key: `by`, with `signature`.
fn vouching(by: &str, signature: &str) -> Value {
    Value::mapping(vec![
        ("by", Value::text(by)),
        ("signature", armoured(signature)),
    ])
}

/// `source` with a `recovery:` block at its end, for `record`, vouched for
/// by `by` with `signature`.
///
/// # Errors
///
/// A file the editor does not edit, or one with a recovery key.
fn with_block(source: &str, record: &Recovery, by: &str, signature: &str) -> Result<String, Error> {
    let mut document = document(source)?;
    document.apply(&Operation::Insert {
        path: At::root(),
        key: "recovery".to_owned(),
        value: Value::mapping(vec![
            ("key", Value::text(&record.key.to_string())),
            ("created", Value::plain(&record.created.to_string())),
            ("scope", Value::text(&record.scope)),
            ("made", vouching(by, signature)),
        ]),
        placement: atomos_config::edit::Placement::Last,
    })?;
    Ok(document.into_text())
}

/// `source`, the project's file that reads as `read`, with what `whose`
/// signed of its recovery key signed again: by `by` with `key`, where they
/// removed `whose` -- the voucher and each replacement; their
/// acknowledgements are withdrawn with them, and the uses said again -- or
/// by `whose` themselves, their key renewed, every one of them.
///
/// # Errors
///
/// A recovery key that does not read, or a key that cannot sign.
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
    let mut document = document(&source)?;
    let block = block(&document)?;
    if recovery.made.by.value == whose {
        let record = schema::read(&display, recovery)?;
        vouched_in(&mut document, by, &record.made_by(key)?.to_string())?;
    }
    let statements = schema::rotations(&display, recovery)?;
    for (index, (rotated, rotation)) in recovery.rotated.iter().zip(statements).enumerate() {
        if rotated.by.value == whose {
            let item = block.clone().key("rotated").index(index);
            let whose = (&item, "a replacement of the recovery key");
            set(&mut document, whose, "by", Scalar::Text(by.to_owned()))?;
            let signature = rotation.signed_by(key)?.to_string();
            set(&mut document, whose, "signature", armoured_text(&signature))?;
        }
    }
    let read_uses = schema::uses(&display, recovery)?;
    for (index, (used, (record, _))) in recovery.used.iter().zip(read_uses).enumerate() {
        let Some(acknowledged) = used.acknowledged.as_ref().filter(|it| it.by.value == whose)
        else {
            continue;
        };
        let at = block.clone().key("used").index(index).key("acknowledged");
        if by != whose {
            document.apply(&Operation::Remove { path: at })?;
            continue;
        }
        let signature = Acknowledgement {
            used: record,
            because: acknowledged.because.value.clone(),
        }
        .signed_by(key)?;
        let whose = (&at, "an acknowledgement of a use of the recovery key");
        set(
            &mut document,
            whose,
            "signature",
            armoured_text(&signature.to_string()),
        )?;
    }
    Ok(document.into_text())
}

/// `source` with the `index`th use of its recovery key acknowledged by `by`,
/// `because`, with `signature`.
///
/// # Errors
///
/// A file with no recovery key, or not that many uses.
fn acknowledged_in(
    source: &str,
    index: usize,
    (by, because): (&str, &str),
    signature: &str,
) -> Result<String, Error> {
    let mut document = document(source)?;
    let used = block(&document)?.key("used").index(index);
    anyhow::ensure!(document.contains(&used), "no such use of the recovery key");
    put(
        &mut document,
        &used,
        (
            "acknowledged",
            Value::mapping(vec![
                ("by", Value::text(by)),
                ("because", Value::text(because)),
                ("signature", armoured(signature)),
            ]),
        ),
        &USE,
    )?;
    Ok(document.into_text())
}

/// `atomos admin recovery-key --acknowledge <name> --because <why>`: the
/// oldest use of the project's recovery key that admitted `name` and waits,
/// acknowledged by the administrator at the keyboard -- one admitted
/// independently of it: not `name`, nor by way of them or of another use
/// nobody acknowledged -- signing the use and `because`.
///
/// # Errors
///
/// A project with no recovery key, no use admitting `name` that waits, a
/// reason that is none or more than a line, an administrator who is `name`
/// or none, or a file that cannot be written.
pub(crate) fn acknowledged(
    project: &Path,
    (name, because): (&str, &str),
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let display = project.display().to_string();
    let before = read(project)?;
    let Some(recovery) = &before.recovery else {
        anyhow::bail!("{display} has no recovery key, and no use of it to acknowledge");
    };
    anyhow::ensure!(
        !because.trim().is_empty() && !because.chars().any(char::is_control),
        "`--because` says, on one line, why the recovery key was used rightly"
    );
    let Some(index) = recovery
        .used
        .iter()
        .position(|used| used.admitted.value == name && used.acknowledged.is_none())
    else {
        anyhow::bail!("no use of the recovery key that admitted {name:?} waits to be acknowledged");
    };
    vault::asked_for_opening(asking)?;
    let own = vault::administrator_key(asking)?;
    let admin = acting(project, &own)?;
    anyhow::ensure!(
        admin.name != name,
        "the use admitted you: another administrator acknowledges it -- nobody vouches for their \
         own admission"
    );
    if let Some(through) = atomos_config::schema::recovery::dependent(
        recovery,
        &before.administrators,
        name,
        &admin.name,
    ) {
        anyhow::bail!(
            "your admission leads back through {through}: what you vouch for the use rests on it, \
             or on another use nobody acknowledged. It can be acknowledged once an administrator \
             admitted independently of it signs"
        );
    }
    let (record, _) = atomos_config::schema::recovery::uses(&display, recovery)?.swap_remove(index);
    let signature = Acknowledgement {
        used: record.clone(),
        because: because.to_owned(),
    }
    .signed_by(&own)?;
    let original = crate::reading::hand_written(project)?;
    let changed = acknowledged_in(
        &original,
        index,
        (&admin.name, because),
        &signature.to_string(),
    )?;
    checked_write(project, &original, &changed)?;

    let mut summary = Summary::new("Use of the recovery key acknowledged");
    summary.row([
        "Use".to_owned(),
        format!(
            "on {}, admitting {name}, whose key is {}",
            record.on, record.fingerprint
        ),
    ]);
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

/// The recovery key of `document` vouched for by `by` with `signature`, in
/// place of whoever vouched for it before: what a replacement, a removal or
/// a renewal of that administrator makes of it.
///
/// # Errors
///
/// A file with no recovery key.
fn vouched_in(
    document: &mut atomos_config::edit::Document,
    by: &str,
    signature: &str,
) -> Result<(), Error> {
    let block = block(document)?;
    put(document, &block, ("made", vouching(by, signature)), &BLOCK)
}

/// `source` with `used`, signed by the recovery key with `signature`, at the
/// end of the block's `used` -- begun where there is none.
///
/// # Errors
///
/// A file with no recovery key.
fn used_in(source: &str, used: &RecoveryUse, signature: &str) -> Result<String, Error> {
    let mut document = document(source)?;
    let block = block(&document)?;
    let item = Value::mapping(vec![
        ("on", Value::plain(&used.on.to_string())),
        ("admitted", Value::text(&used.admitted)),
        ("fingerprint", Value::text(&used.fingerprint)),
        ("admission", Value::text(&used.admission)),
        ("signature", armoured(signature)),
    ]);
    appended(&mut document, &block, ("used", item), &BLOCK)?;
    Ok(document.into_text())
}

/// `source` with the recovery key `old` replaced on `new`'s day by `new`,
/// which `by` vouched for with `signature`, and `old` kept at the end of the
/// block's `rotated` -- begun where there is none -- covering `uses`, linked
/// to `new` by `by`'s signature `linked`.
///
/// # Errors
///
/// A file with no recovery key, or one missing a field of it.
fn rotated_in(
    source: &str,
    old: &Recovery,
    (by, new): (&str, &Recovery),
    (signature, uses, linked): (&str, usize, &str),
) -> Result<String, Error> {
    let mut document = document(source)?;
    let block = block(&document)?;
    let whose = (&block, "the project's recovery key");
    set(
        &mut document,
        whose,
        "key",
        Scalar::Text(new.key.to_string()),
    )?;
    set(
        &mut document,
        whose,
        "created",
        Scalar::Plain(new.created.to_string()),
    )?;
    set(
        &mut document,
        whose,
        "scope",
        Scalar::Text(new.scope.clone()),
    )?;
    let item = Value::mapping(vec![
        ("key", Value::text(&old.key.to_string())),
        ("created", Value::plain(&old.created.to_string())),
        ("scope", Value::text(&old.scope)),
        ("replaced", Value::plain(&new.created.to_string())),
        ("uses", Value::plain(&uses.to_string())),
        ("by", Value::text(by)),
        ("signature", armoured(linked)),
    ]);
    appended(&mut document, &block, ("rotated", item), &BLOCK)?;
    vouched_in(&mut document, by, signature)?;
    Ok(document.into_text())
}

#[cfg(test)]
mod tests {
    use atomos_output::Summary;
    use atomos_recovery::{Presentation, ProjectRecoveryKey};
    use atomos_vault::administrator::{PrivateKey, Recovery, RecoveryUse};

    use super::{
        acknowledged_in, kept_new, kept_safe, rotated_in, shown, taken_back, used_in, vouched_in,
        with_block,
    };

    const PROJECT: &str = "name: office\n# the machines\nmachines:\n  - name: gw\n";

    /// Verifies: CLI-044, CLI-026 -- the recovery key's words go to a file
    /// named that is not there, never to `-`, standard output, and never
    /// over a file. Technique: equivalence partition of `--recovery-key-
    /// output`'s value. Oracle: the destination, and each refusal's text.
    #[test]
    fn a_new_key_s_words_go_to_a_free_file_and_never_to_standard_output() {
        let output = atomos_output::Output::new(false);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let free = directory.path().join("recovery.txt");
        assert!(matches!(
            super::destination(Some(&free), &output),
            Ok(super::Destination::Written(file)) if file == free
        ));
        let refused = super::destination(Some(std::path::Path::new("-")), &output)
            .expect_err("standard output");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with("--recovery-key-output - would write the recovery key's words"),
            "{said}"
        );
        std::fs::write(&free, "there").expect("written");
        assert!(super::destination(Some(&free), &output).is_err());
        assert_eq!(std::fs::read_to_string(&free).expect("read"), "there");
    }

    fn record(created: &str, scope: &str) -> Recovery {
        Recovery {
            key: PrivateKey::generate()
                .and_then(|key| key.public())
                .expect("a key"),
            created: created.parse().expect("a day"),
            scope: scope.to_owned(),
        }
    }

    /// `source` with its recovery key vouched for by `by` with `signature`.
    fn made_in(source: &str, by: &str, signature: &str) -> anyhow::Result<String> {
        let mut document = super::document(source)?;
        vouched_in(&mut document, by, signature)?;
        Ok(document.into_text())
    }

    #[test]
    fn a_recovery_key_is_written_at_the_end_and_vouched_for_again_in_place() {
        let first = record("2026-12-12", "office");
        let written = with_block(PROJECT, &first, "ada", "ONE\nTWO\n").expect("written");
        assert_eq!(
            written,
            format!(
                "{PROJECT}\nrecovery:\n  key: {}\n  created: 2026-12-12\n  scope: office\n  \
                 made:\n    by: ada\n    signature: |\n      ONE\n      TWO\n",
                first.key
            )
        );
        let again = made_in(&written, "bert", "THREE\n").expect("vouched for");
        assert!(
            again.ends_with("  made:\n    by: bert\n    signature: |\n      THREE\n"),
            "{again}"
        );
        // A block followed by another keeps what follows, and the blank line
        // and the comment before it.
        let followed = format!("{written}\n# after\nsites: []\n");
        let again = made_in(&followed, "bert", "THREE\n").expect("vouched for");
        assert!(
            again.ends_with("      THREE\n\n# after\nsites: []\n"),
            "{again}"
        );
        assert!(made_in(PROJECT, "bert", "X").is_err());
        // A file that ends in a blank line gets no second one.
        let blank = with_block("name: office\n\n", &first, "ada", "ONE\n").expect("written");
        assert!(blank.starts_with("name: office\n\nrecovery:\n"), "{blank}");
        // A second recovery key is refused, as the reader would refuse it.
        assert!(with_block("recovery: []\n", &first, "ada", "ONE\n").is_err());
    }

    #[test]
    fn a_use_is_recorded_at_the_end_of_used_begun_where_there_is_none() {
        let first = record("2026-12-12", "office");
        let written = with_block(PROJECT, &first, "ada", "ONE\n").expect("written");
        let used = RecoveryUse {
            on: "2027-03-01".parse().expect("a day"),
            admitted: "bert".to_owned(),
            fingerprint: "SHA256:abc".to_owned(),
            admission: "SHA256:def".to_owned(),
        };
        let once = used_in(&written, &used, "USED\n").expect("recorded");
        assert!(
            once.ends_with(
                "  used:\n    - on: 2027-03-01\n      admitted: bert\n      fingerprint: \
                 SHA256:abc\n      admission: SHA256:def\n      signature: |\n        USED\n"
            ),
            "{once}"
        );
        let twice = used_in(&once, &used, "AGAIN\n").expect("recorded");
        assert!(
            twice.ends_with(
                "        USED\n    - on: 2027-03-01\n      admitted: bert\n      \
                 fingerprint: SHA256:abc\n      admission: SHA256:def\n      \
                 signature: |\n        AGAIN\n"
            ),
            "{twice}"
        );
        // Acknowledged, in the use's own record; a reason that reads as
        // text written plain, one that would not quoted.
        let acknowledged =
            acknowledged_in(&twice, 0, ("carl", "it's right"), "ACK\n").expect("acknowledged");
        assert!(
            acknowledged.contains(
                "        USED\n      acknowledged:\n        by: carl\n        because: it's \
                 right\n        signature: |\n          ACK\n    - on:"
            ),
            "{acknowledged}"
        );
        let quoted =
            acknowledged_in(&twice, 1, ("carl", "yes: really"), "ACK\n").expect("acknowledged");
        assert!(quoted.contains("because: 'yes: really'"), "{quoted}");
        assert!(acknowledged_in(&twice, 2, ("carl", "x"), "ACK\n").is_err());
        assert!(acknowledged_in(PROJECT, 0, ("carl", "x"), "ACK\n").is_err());
        assert_eq!(twice.matches("used:").count(), 1);
        // A use is recorded at the end of `used`, before a field after it.
        let spaced = format!("{once}\n  rotated:\n    - key: k\n");
        let after = used_in(&spaced, &used, "AGAIN\n").expect("recorded");
        assert!(
            after.ends_with("        AGAIN\n\n  rotated:\n    - key: k\n"),
            "{after}"
        );
        assert!(used_in(PROJECT, &used, "X").is_err());
    }

    #[test]
    fn a_key_rotated_names_the_new_and_keeps_the_old_under_rotated() {
        // The project renamed between the two: each key keeps the scope it
        // was derived under.
        let old = record("2026-06-01", "office");
        let new = record("2026-12-12", "home");
        let written = with_block(PROJECT, &old, "ada", "ONE\n").expect("written");
        let rotated =
            rotated_in(&written, &old, ("bert", &new), ("TWO\n", 0, "LINK\n")).expect("rotated");
        assert!(
            rotated.contains(&format!(
                "recovery:\n  key: {}\n  created: 2026-12-12\n  scope: home\n  made:\n    by: \
                 bert\n    signature: |\n      TWO\n  rotated:\n    - key: {}\n      created: \
                 2026-06-01\n      scope: office\n      replaced: 2026-12-12\n      uses: 0\n      \
                 by: bert\n      signature: |\n        LINK\n",
                new.key, old.key
            )),
            "{rotated}"
        );
        let third = record("2026-12-20", "home");
        let again =
            rotated_in(&rotated, &new, ("ada", &third), ("THREE\n", 2, "LINK\n")).expect("rotated");
        assert_eq!(again.matches("rotated:").count(), 1);
        assert!(
            again.contains(&format!(
                "        LINK\n    - key: {}\n      created: 2026-12-12\n      scope: home\n      \
                 replaced: 2026-12-20\n      uses: 2\n      by: ada\n",
                new.key
            )),
            "{again}"
        );
        assert!(rotated_in(PROJECT, &old, ("bert", &new), ("X", 0, "X")).is_err());
        let keyless = written.replace(&format!("  key: {}\n", old.key), "");
        let said = rotated_in(&keyless, &old, ("bert", &new), ("X", 0, "X"))
            .expect_err("no key")
            .to_string();
        assert!(said.contains("has no key"), "{said}");
        let scopeless = written.replace("  scope: office\n", "");
        let said = rotated_in(&scopeless, &old, ("bert", &new), ("X", 0, "X"))
            .expect_err("no scope")
            .to_string();
        assert!(said.contains("has no scope"), "{said}");
    }

    #[test]
    fn a_key_file_is_never_written_over_and_taken_back_where_what_names_it_fails() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-recovery-taken-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = temporary.path().join("recovery.txt");
        taken_back(Ok(()), Some(&file)).expect("nothing failed");
        // Where no file was written, what failed is said as it was.
        let error =
            taken_back::<()>(Err(anyhow::anyhow!("the disk is full")), None).expect_err("failed");
        assert_eq!(atomos_error::said(error.as_ref()), "the disk is full");
        std::fs::write(&file, "a key").expect("written");
        let error = taken_back::<()>(Err(anyhow::anyhow!("the disk is full")), Some(&file))
            .expect_err("failed");
        let said = atomos_error::said(error.as_ref());
        assert!(
            said.contains("was taken away again") && said.contains("the disk is full"),
            "{said}"
        );
        assert!(!file.exists());
        // A file made meanwhile is never written over.
        std::fs::write(&file, "another's").expect("written");
        let error = kept_new(&file, "words", 0o600).expect_err("refused");
        assert!(
            error.to_string().contains("was made meanwhile"),
            "{}",
            atomos_error::said(error.as_ref())
        );
        assert_eq!(std::fs::read_to_string(&file).expect("there"), "another's");
        std::fs::remove_file(&file).expect("taken away");
        kept_new(&file, "words", 0o600).expect("written");
        assert_eq!(std::fs::read_to_string(&file).expect("there"), "words");
        std::fs::remove_file(&file).expect("taken away");
        // A directory where the file was is not taken away, and is said.
        std::fs::create_dir(&file).expect("in the way");
        let error = taken_back::<()>(Err(anyhow::anyhow!("the disk is full")), Some(&file))
            .expect_err("failed");
        assert!(
            atomos_error::said(error.as_ref()).contains("could not be taken away"),
            "{}",
            atomos_error::said(error.as_ref())
        );
    }

    #[test]
    fn the_words_are_shown_a_cell_each_beside_their_positions() {
        // The blank sheet's boxes stand where words would: the layout is
        // the same, and no word is needed to hold it to.
        let sheet = Presentation::blank_sheet::<ProjectRecoveryKey>("office", super::WORDS)
            .expect("every kind has a blank sheet");
        let mut summary = Summary::new("Recovery key to write down");
        for line in shown(&sheet) {
            match line {
                super::Laid::Row(cells) => summary.row(cells),
                super::Laid::Section(heading) => summary.section(heading),
            };
        }
        let mut expected = Summary::new("Recovery key to write down");
        expected.row(["Key", sheet.title()]);
        expected.row(["", &sheet.language()]);
        expected.section("The 27 words");
        for row in 0..9 {
            let first = row * 3 + 1;
            expected.row([
                first.to_string(),
                String::new(),
                (first + 1).to_string(),
                String::new(),
                (first + 2).to_string(),
                String::new(),
            ]);
        }
        expected.section("Notice");
        expected.row([sheet.notice()]);
        assert_eq!(summary, expected);
    }

    #[test]
    fn the_advice_offers_the_blank_sheet_and_asks_for_the_words_back() {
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
                "On a sheet",
                "`atomos admin recovery-key --blank-sheet <file>` writes its blank sheet -- the \
                 title and 27 numbered boxes, no word -- for any printer; the words go in by \
                 hand, never through a printer, as its spool keeps what it prints",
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
                 is left; every use is recorded and said",
            ]);
            assert_eq!(summary, expected);
        }
    }
}
