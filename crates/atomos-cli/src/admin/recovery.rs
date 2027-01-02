// SPDX-License-Identifier: Apache-2.0

//! The project's one recovery key (Q-384): `atomos init` makes it, `atomos
//! key create recovery` makes it for a project that has none, and `atomos
//! key rotate recovery` replaces it; `atomos admin add --recovery` admits an
//! administrator with it, where no administrator is left to, and `atomos
//! admin confirm` confirms that use.
//!
//! The private half is a code of the recovery engine, whose 27 words are
//! shown once -- or written to the file named with `--recovery-key-file`,
//! and nowhere else -- in the form a person writes on paper by hand and
//! types back ([`RecoveryKey`]). The public half is the project's
//! file's, under `recovery`, vouched for by the administrator who made it;
//! the vault is encrypted to it beside the administrators, so that it opens
//! with every administrator gone. Every admission it signs is recorded
//! under `recovery.used`, signed by the key, and said by `validate`, `build`
//! and `test` until another administrator confirms it, signing the use and
//! the reason; an approval it signs (`atomos approve --recovery`) is said by
//! the machine that takes it. A read with it is seen by nobody: the vault,
//! and each device's unlock key escrowed to it on the device's ESPs, open
//! with its words offline, a computation on a file that writes nothing, so
//! that the paper's custody is the one wall.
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

use std::path::Path;
use std::time::Instant;

use anyhow::{Context as _, Error};
use atomos_config::schema::administrators::change::{self, Admission, Change};
use atomos_output::{Output, Summary};
use atomos_recovery::{
    Administrator, Cell, Ceremony, Committed, Confirmed, Event, Kind as _, Language, Ledger,
    Outcome, Presentation, Print, ProjectRecoveryKey, ROW, ROWS, Surface, Unrooted,
};
use atomos_secret::SecretString;
use atomos_vault::administrator::{
    Confirmation, Day, PrivateKey, PublicKey, Recovery, RecoveryKey, RecoveryUse, Rotation, Typed,
    covered,
};
use atomos_vault::project;
use atomos_yaml_edit::Replacement;

use super::departure::{self, Derives};
use super::sheet::{self, Said};
use super::{
    ADMITTING, READABLE, RECOVERY, Undoing, acting, admittee, applied, checked_write, read,
    readable, recipients, same_recipients, taken_away, together,
};
use crate::vault::{self, Asking, Performance};

/// The question the recovery key is asked with, where no file holds it.
const TYPED: &str = "the recovery key's 27 words, as they stand on the paper";

/// The question a new recovery key is confirmed with: its words, typed back
/// from the paper they were written on.
const TYPED_BACK: &str = "the recovery key's 27 words, typed back from your paper";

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

/// `atomos key create recovery`: a recovery key for the project whose file
/// is `project`, which has none -- vouched for by the administrator at the
/// keyboard, the vault encrypted to it as well, once its words are shown --
/// or written to the file `writing` names -- and typed back from the paper;
/// its emergency sheet written first, where `writing` names one, and its
/// print recorded. Rehearsed,
/// every check made that needs no passphrase, and nothing written or asked.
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
    crate::register::writable(project, output)?;
    free_both(writing)?;
    performance.ready(&vault::opening_asks(project))?;
    let asking = match performance {
        Performance::Rehearsed { .. } => return made_rehearsed(project, &before, writing, output),
        Performance::Performed(asking) => asking,
    };
    vault::asked_for_opening(project, asking)?;
    let own = vault::administrator_key(asking)?;
    made_with(
        &mut vault::Guard::taken(project)?,
        &own,
        writing,
        (asking, output),
    )
}

/// [`made`] rehearsed, once the project `before` -- whose file is
/// `project` -- is found to have no recovery key and the files named not
/// there: the vault there, and the key at the keyboard, by its public half,
/// an owner's -- what would be done said, and nothing written or asked.
///
/// # Errors
///
/// No vault, and a key that is no owner's.
fn made_rehearsed(
    project: &Path,
    before: &atomos_config::project::Project,
    writing: Writing<'_>,
    output: &Output,
) -> Result<(), Error> {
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
            || "shown once, and typed back from the paper".to_owned(),
            |file| {
                format!(
                    "written to {}, and typed back from the paper",
                    file.display()
                )
            },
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
    (file, sheet): Writing<'_>,
    (asking, output): (&Asking, &Output),
) -> Result<(), Error> {
    let project = &guard.project().to_owned();
    let before = read(project)?;
    let mut recorded = Recorded::of(&before);
    let first = unrooted(project, &before)?;
    free_both((file, sheet))?;
    let admin = acting(project, own)?;
    // What would refuse the key is found before its words are shown, so
    // that nobody writes a paper for nothing -- and stays found: the vault's
    // lock, held by `guard` over the reading, the words written down and
    // typed back, and the writing, lets no change be made meanwhile.
    let listed = recipients(project, &before)?;
    same_recipients(project, &guard.opened_with(own)?, &listed)?;
    crate::register::writable(project, output)?;
    let ceremony = Ceremony::begin(&first, WORDS).context("making the recovery key")?;
    let scope = before.name.value.clone();
    let said = Said::of(project, &before, &admin.name);
    sheet_first(&said, &scope, sheet, output)?;
    let (committed, event) = taken_back(
        written_down(ceremony, (&scope, file), (asking, output)),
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
        put_in_place(project, (&original, changed), &sealed, None)?;
        Ok((record, sealed.replacements(), logging))
    })();
    let (record, written, logging) =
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
    crate::register::listed(project, logging, output)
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
    let (_, recovery) = replaceable(project, writing, output)?;
    let replacing = replacing(project);
    let old = atomos_config::schema::recovery::read(&project.display().to_string(), &recovery)?;
    let path = vault::existing(project)?;
    departure::preview(&path, &[leaver(&old.key)], &replacing.departing, output)?;
    asking.ready(&vault::opening_asks(project))?;
    vault::asked_for_opening(project, asking)?;
    let own = vault::administrator_key(asking)?;
    rotated_with(project, (&own, &replacing), writing, (asking, output))
}

/// The recovery key whose public half is `key`, as one who leaves the
/// vault where it is replaced: whoever saw its paper could read every
/// entry.
pub(crate) fn leaver(key: &PublicKey) -> atomos_vault::departure::Leaver {
    atomos_vault::departure::Leaver {
        fingerprint: key.fingerprint(),
        name: RECOVERY.to_owned(),
    }
}

/// The project whose file is `project`, read, and its recovery key: refused
/// where it has none to replace, where its register takes no act now
/// ([`crate::register::writable`]: lost, or begun with another vault), or
/// where a file `writing` names for the new one is there.
///
/// # Errors
///
/// As said, or a project that does not read.
pub(crate) fn replaceable(
    project: &Path,
    (file, sheet): Writing<'_>,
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
    free_both((file, sheet))?;
    Ok((before, recovery))
}

/// What a replacement of the project's recovery key reads of its project
/// before anything is changed: what the departure of the key replaced reads
/// of it, and the devices whose unlock key the old key keeps.
pub(crate) struct Replacing {
    /// What the departure of the key replaced reads of the project.
    pub(crate) departing: Derives,
    /// The devices whose unlock key is escrowed to the recovery key.
    escrowed: Escrowed,
}

/// The [`Replacing`] of the project whose file is `project`: its machines
/// read -- or, where they do not read, why, said by both.
pub(crate) fn replacing(project: &Path) -> Replacing {
    let escrowed = crate::reading::resolution(project)
        .and_then(|read| Ok(escrowed(&read.project().machines, read.machines()?)))
        .unwrap_or_else(|error| Escrowed::Unread(atomos_error::said(error.as_ref())));
    Replacing {
        departing: Derives::of(project),
        escrowed,
    }
}

/// [`rotated`], with the administrator's key open already and the project's
/// machines read before anything was changed, as `replacing` says them, and
/// the departure of the key replaced made in the same act -- also where
/// `atomos admin remove --rotate-recovery` does this before it removes: the
/// vault is never written without the key it replaced, and with nothing
/// made anew, should the removal not follow.
///
/// # Errors
///
/// As [`rotated`].
pub(crate) fn rotated_with(
    project: &Path,
    (own, replacing): (&PrivateKey, &Replacing),
    writing: Writing<'_>,
    (asking, output): (&Asking, &Output),
) -> Result<(), Error> {
    let display = project.display().to_string();
    let (file, sheet) = writing;
    let (before, recovery) = replaceable(project, writing, output)?;
    let recovery = &recovery;
    let mut recorded = Recorded::of(&before);
    let admin = acting(project, own)?;
    let old = atomos_config::schema::recovery::read(&display, recovery)?;
    let listed = recipients(project, &before)?;
    same_recipients(project, &vault::opened_with(project, own)?, &listed)?;
    let authority = Administrator::signed(&own.public()?.fingerprint());
    let ceremony = Ceremony::replace(&authority, WORDS).context("making the recovery key")?;
    let scope = before.name.value.clone();
    let said = Said::of(project, &before, &admin.name);
    sheet_first(&said, &scope, sheet, output)?;
    let (committed, event) = taken_back(
        written_down(ceremony, (&scope, file), (asking, output)),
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
        let (departed, sealed) = departed_and_sealed(
            project,
            (&opened, &mut rekeyed, &guard),
            (&old.key, &replacing.departing),
            [own, key.key()],
        )?;
        crate::register::pended(logging.as_ref())?;
        put_in_place(project, (&original, changed), &sealed, Some(&departed))?;
        Ok((record, guard.path().to_owned(), departed, logging))
    })();
    let (record, path, departed, logging) =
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
            path.display()
        ),
    ]);
    // What the replacement leaves to the old paper. Whether a device gets
    // a new key of its own after it is the owner's question esc-1
    // (offene-fragen.md), and 04-escrowrotation renews the escrows: the
    // block that changes either rewrites this row, the documentation of
    // `rotated` and the pages that say the same.
    summary.row(["Still opens", &still_opened(&replacing.escrowed)]);
    summary.row(["Recorded", &recorded.said()]);
    departure::said(
        &mut summary,
        &departed.plan,
        &replacing.departing,
        &[leaver(&old.key)],
    );
    output.summary(&summary);
    // Logged once the key is said: a register that is not written now
    // logs it at its next write, and the key is never lost to it.
    crate::register::listed(project, logging, output)
}

/// The departure of the recovery key `old` from `rekeyed`, `opened`
/// encrypted anew, as `departing` reads the project whose file is
/// `project`, and the vault sealed by `guard` as it is written: sealed
/// first, it opens with each of `openers` -- the administrator's key and
/// the new recovery key -- as `opened` was, and once more after the
/// departure, its keys in it.
///
/// # Errors
///
/// As [`departure::departed`], a vault that cannot be sealed, or one that
/// does not open or differs.
fn departed_and_sealed<'g>(
    project: &Path,
    (opened, rekeyed, guard): (&project::Vault, &mut project::Vault, &'g vault::Guard),
    (old, departing): (&PublicKey, &Derives),
    openers: [&PrivateKey; 2],
) -> Result<(departure::Departed, vault::Prepared<'g>), Error> {
    let sealed = guard.prepared(rekeyed)?;
    for opener in openers {
        let again = project::Vault::open(sealed.text(), opener)
            .context("opening the vault encrypted anew")?;
        super::renew::alike(opened, &again)?;
    }
    let departed = departure::departed(project, rekeyed, &[leaver(old)], departing)?;
    let sealed = guard.prepared(rekeyed)?;
    for opener in openers {
        project::Vault::open(sealed.text(), opener)
            .context("opening the vault encrypted anew, after the departure")?;
    }
    Ok((departed, sealed))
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
    free(Some(file))?;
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

/// The new code of `ceremony` for the scope `name` shown -- or written to
/// `file`, where one is named, for its owner alone and never over another --
/// to be written down on paper, and typed back from it: the code committed,
/// and its event. Nothing of the project is changed before; and where it is
/// not typed back, `file` is taken away again.
///
/// # Errors
///
/// The file is there, the words were not typed back -- nothing typed, or
/// three times wrong -- or ten minutes passed without input.
fn written_down(
    mut ceremony: Ceremony<ProjectRecoveryKey>,
    (name, file): (&str, Option<&Path>),
    (asking, output): (&Asking, &Output),
) -> Result<(Committed<ProjectRecoveryKey>, Event<ProjectRecoveryKey>), Error> {
    let started = Instant::now();
    ceremony.show(started.elapsed());
    let mut summary = Summary::new("Recovery key to write down");
    if let Some(file) = file {
        let presentation = ceremony.presentation(Surface::File, name)?;
        kept_new(
            file,
            presentation.rows_text().expose_secret().as_bytes(),
            0o600,
        )?;
        summary.row(["Key", presentation.title()]);
        summary.row([
            "Written to".to_owned(),
            format!("{}, for you alone", file.display()),
        ]);
    } else {
        shown(
            &mut summary,
            &ceremony.presentation(Surface::Terminal, name)?,
        );
    }
    kept_safe(&mut summary, file.is_some());
    output.summary(&summary);
    let typed = typed_back(ceremony, &started, (asking, output));
    let confirmed = taken_back(typed, (file, HELD_KEY))?;
    Ok(confirmed.commit())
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
    loop {
        let typed = asking.asked(TYPED_BACK)?;
        // Nothing typed -- the end of input, or Enter alone -- ends it: the
        // person stopped.
        anyhow::ensure!(
            !typed.expose_secret().trim().is_empty(),
            "nothing was typed back: the key is void -- destroy any paper you wrote it on. {UNMADE}"
        );
        match ceremony.confirm(typed.expose_secret(), started.elapsed()) {
            Outcome::Confirmed(confirmed) => return Ok(confirmed),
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
    (granting, file): (super::Granting<'_>, Option<&Path>),
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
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
    } = typed(file, asking, (&recovery.scope.value, &theirs.key))?;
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
    together(project, (&original, changed), (&guard, &opened), ADMITTING)?;
    crate::register::listed(project, logging, output)?;

    let mut summary = Summary::new("Administrator admitted by the recovery key");
    if let Some(corrected) = &corrected {
        summary.row(["Paper", &corrected.to_string()]);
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
/// another administrator confirms that `name` was admitted.
fn recorded_use(summary: &mut Summary, on: &impl std::fmt::Display, display: &str, name: &str) {
    summary.section("Recorded");
    summary.row([
        "Use".to_owned(),
        format!("on {on}, under recovery.used in {display}, signed by the recovery key"),
    ]);
    summary.row([
        "Said".to_owned(),
        format!(
            "by validate, build and test, until another administrator confirms it: `atomos \
             admin confirm {name} --because <why>`"
        ),
    ]);
}

/// The recovery key made under the scope `scope`, whose project's file
/// lists `listed`: its words read from `file` where one is named, and typed on
/// the terminal -- or, where nobody is there, read from standard input --
/// otherwise; read and verified by the recovery engine, the one word it
/// corrected said with it.
///
/// # Errors
///
/// A file that cannot be read, or words that are not the project's
/// recovery key: nothing is changed.
pub(crate) fn typed(
    file: Option<&Path>,
    asking: &Asking,
    (scope, listed): (&str, &PublicKey),
) -> Result<Typed, Error> {
    let written = if let Some(file) = file {
        SecretString::from(
            std::fs::read_to_string(file)
                .with_context(|| format!("reading the recovery key from {}", file.display()))?,
        )
    } else {
        asking.asked(TYPED)?
    };
    RecoveryKey::read(written.expose_secret(), scope, listed).context("reading the recovery key")
}

/// Refused where `file`, named to write the recovery key to, is there:
/// nothing is written over, and nothing is made before that is known.
///
/// # Errors
///
/// The file is there.
pub(crate) fn free(file: Option<&Path>) -> Result<(), Error> {
    if let Some(file) = file {
        anyhow::ensure!(
            !file.exists(),
            "{} is there already: the recovery key is written only to a file that is not, \
             never over one -- name another",
            file.display()
        );
    }
    Ok(())
}

/// [`free`] of both files `writing` names, the words' and the blank
/// sheet's, and refused where they are one file: the sheet would be written
/// where the words are to go.
///
/// # Errors
///
/// A file that is there, or one file named for both.
pub(crate) fn free_both((file, sheet): Writing<'_>) -> Result<(), Error> {
    free(file)?;
    free(sheet)?;
    anyhow::ensure!(
        file.is_none() || file != sheet,
        "--recovery-key-file and --blank-sheet-output name one file: the words and the \
         emergency sheet go to two"
    );
    Ok(())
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
    departed: Option<&departure::Departed>,
) -> Result<(), Error> {
    let mut files = vec![Replacement {
        path: project.to_owned(),
        before: Some(original.to_owned()),
        after: Some(changed),
        mode: READABLE,
    }];
    files.extend(sealed.replacements());
    files.extend(
        departed
            .into_iter()
            .flat_map(|departed| departed.files.clone()),
    );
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

/// The key's `presentation` in `summary`: its title and language a row
/// each, then its nine rows in columns -- each word beside its position, as
/// the paper numbers it -- and its notice.
fn shown(summary: &mut Summary, presentation: &Presentation) {
    summary.row(["Key", presentation.title()]);
    summary.row(["", &presentation.language()]);
    summary.section(format!("The {} words", ROWS * ROW));
    let mut table = summary.table(["Place", "Word", "Place", "Word", "Place", "Word"]);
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
    summary.section("Notice");
    summary.line(presentation.notice());
}

/// What to do with the key, said in `summary` -- `in_file` where its words
/// were written to a file rather than shown: on paper, kept apart, by the
/// ways its kind reaches paper, typed back before anything is made, used
/// where no administrator is left, and kept from every copy: what its
/// words open is read by whoever sees them, seen by nobody (attack-r61-1).
fn kept_safe(summary: &mut Summary, in_file: bool) {
    summary.section("Keep it");
    summary.row([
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
    ]);
    summary.row(["Where", atomos_status::card::KEPT_APART]);
    for advice in ProjectRecoveryKey::PRINTED
        .iter()
        .filter_map(|print| offered(*print))
    {
        summary.row(["On a sheet", advice]);
    }
    summary.row([
        "Then",
        "type the 27 words back below, from the paper: nothing is made until they match",
    ]);
    summary.row([
        "Use it",
        "`atomos admin add --recovery <name>` admits an administrator with it when none is \
         left, and that is recorded and said; but its words open the project's vault, and with a \
         device's disk that device's vault and pools, offline and seen by nobody: never \
         photograph or scan the paper, and keep it in a sealed envelope whose seal you check",
    ]);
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
/// the administrator at the keyboard -- one admitted independently of it:
/// not `name`, nor by way of them or of another use nobody confirmed --
/// signing the use and `because`. Rehearsed, every check made by the
/// public half of the key at the keyboard, and nothing written or asked.
///
/// # Errors
///
/// A project with no recovery key, no use admitting `name` that waits, a
/// reason that is none or more than a line, an administrator who is `name`
/// or none, or a file that cannot be written.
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
    performance.ready(&vault::opening_asks(project))?;
    let own = match performance {
        Performance::Rehearsed { .. } => None,
        Performance::Performed(asking) => {
            vault::asked_for_opening(project, asking)?;
            Some(vault::administrator_key(asking)?)
        }
    };
    let admin = match &own {
        Some(own) => acting(project, own)?,
        None => super::acting_rehearsed(project)?,
    };
    anyhow::ensure!(
        admin.name != name,
        "the use admitted you: another administrator confirms it -- nobody vouches for their \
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
             or on another use nobody confirmed. It can be confirmed once an administrator \
             admitted independently of it signs"
        );
    }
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
    use atomos_output::Summary;
    use atomos_recovery::{Presentation, ProjectRecoveryKey};

    use super::{
        Escrowed, HELD_KEY, Replacing, kept_new, kept_safe, replacing, shown, still_opened,
        taken_back,
    };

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
    /// finding 3) -- one way a command asks a person a secret
    /// (`Asking::asked`): each question asked through it, by its words, and
    /// answered by whom the command's asker says. Nothing typed in reads as
    /// no recovery key; nothing typed back ends the ceremony, the key void.
    #[test]
    fn the_recovery_key_s_words_are_asked_the_one_way_a_secret_is() {
        use std::time::{Duration, Instant};

        use atomos_recovery::{Ceremony, Unrooted};
        use atomos_vault::administrator::PrivateKey;

        use crate::vault::Asking;
        use crate::vault::tests::{a_project_s_vault, answered_with_nothing, asked_so_far};
        let asking = Asking::new(false).answered_by(answered_with_nothing);
        let output = atomos_output::Output::new(false);
        asked_so_far();
        let listed = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a public key");
        let unread = super::typed(None, &asking, ("office", &listed))
            .map(|_| ())
            .expect_err("nothing typed");
        let said = atomos_error::said(unread.as_ref());
        assert!(said.starts_with("reading the recovery key"), "{said}");
        assert_eq!(asked_so_far(), [super::TYPED]);
        let (_at, project, _, _) = a_project_s_vault();
        let before = super::read(&project).expect("the project");
        let first = Unrooted::of(&super::Recorded::of(&before)).expect("no recovery key yet");
        let mut ceremony = Ceremony::begin(&first, super::WORDS).expect("begun");
        ceremony.show(Duration::ZERO);
        let unmade = super::typed_back(ceremony, &Instant::now(), (&asking, &output))
            .map(|_| ())
            .expect_err("nothing typed back");
        let said = atomos_error::said(unmade.as_ref());
        assert!(said.starts_with("nothing was typed back"), "{said}");
        assert_eq!(asked_so_far(), [super::TYPED_BACK]);
    }

    #[test]
    fn the_words_are_shown_a_cell_each_beside_their_positions() {
        // The blank sheet's boxes stand where words would: the layout is
        // the same, and no word is needed to hold it to.
        let sheet = Presentation::blank_sheet::<ProjectRecoveryKey>("office", super::WORDS)
            .expect("every kind has a blank sheet");
        let mut summary = Summary::new("Recovery key to write down");
        shown(&mut summary, &sheet);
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
        assert_eq!(summary, expected);
    }

    /// Verifies: REQ-STATUS-35. Technique: partition. Oracle: specification.
    #[test]
    fn the_advice_keeps_the_paper_apart_offers_the_emergency_sheet_and_asks_for_the_words_back() {
        for in_file in [false, true] {
            let mut summary = Summary::new("advice");
            kept_safe(&mut summary, in_file);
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
                "type the 27 words back below, from the paper: nothing is made until they match",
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
        // device of it is said, with why.
        let Replacing {
            escrowed: unread, ..
        } = replacing(&project);
        let Escrowed::Unread(why) = &unread else {
            panic!("machines that do not read");
        };
        let why = why.clone();
        assert!(why.contains("is not written"), "{why}");
        assert_eq!(
            still_opened(&unread),
            still(&format!(
                "every device of the project, whose machines do not read ({why})"
            ))
        );
        atomos_config::recommended::write(at).expect("its choices written");
        let Replacing { escrowed: read, .. } = replacing(&project);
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
