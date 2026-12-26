// SPDX-License-Identifier: Apache-2.0

//! The project's one recovery key (Q-384): `atomos init` makes it, `atomos
//! admin recovery-key` makes it for a project that has none, and replaces it
//! with `--rotate`; `atomos admin add --recovery` admits an administrator
//! with it, where no administrator is left to.
//!
//! The private half is printed once -- or written to the file named with
//! `--recovery-key-file`, and nowhere else -- in the form a person keeps on
//! paper and types back ([`RecoveryKey`]). The public half is the project's
//! file's, under `recovery`, vouched for by the administrator who made it;
//! the vault is encrypted to it beside the administrators, so that it opens
//! with every administrator gone. Every use of it is recorded under
//! `recovery.used`, signed by the key, and said by `validate`, `build` and
//! `test` until another administrator acknowledges it, signing the use and
//! the reason.
//!
//! Where the project keeps an admission register, the register names its
//! recovery key by an act of its own at every making and replacement --
//! judged before the files are written, logged once the key is said
//! ([`crate::register::recovering`]) -- and refuses the admission by the
//! recovery key, as the register of a project without a plane has exactly
//! one administrator (D-20261225-0852).
//!
//! The block is changed by the configuration editor, as the
//! administrators' list is ([`super`]): what is written around it stays as
//! it was.

use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_config::edit::{Operation, Path as At, Replacement, Scalar, Value};
use atomos_output::{Output, Summary};
use atomos_secret::SecretString;
use atomos_vault::administrator::{
    Acknowledgement, PrivateKey, PublicKey, Recovery, RecoveryKey, RecoveryUse, Rotation, covered,
};
use atomos_vault::project;

use super::{
    ADMITTING, PRIVATE, READABLE, RECOVERY, Undoing, acting, admitted_in, admittee, appended,
    applied, armoured, armoured_text, checked_write, document, put, read, readable, recipients_of,
    rotation, same_recipients, set, taken_away, today, together,
};
use crate::vault::{self, Asking};

/// The question the recovery key is asked with, where no file holds it.
const TYPED: &str = "the recovery key, as it was printed";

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
/// at the keyboard, the vault encrypted to it as well, and printed, or
/// written to `file` where one is named.
///
/// # Errors
///
/// A project that has one, a file named that is there, an administrator who
/// is none or whose key has expired, a vault whose recipients differ from
/// the list, or a file that cannot be written.
pub(crate) fn made(
    project: &Path,
    file: Option<&Path>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    asking.ready(&vault::opening_asks(project))?;
    vault::asked_for_opening(project, asking)?;
    let own = vault::administrator_key(asking)?;
    made_with(project, &own, file, output)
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
    file: Option<&Path>,
    output: &Output,
) -> Result<(), Error> {
    let display = project.display().to_string();
    let before = read(project)?;
    if let Some(recovery) = &before.recovery {
        anyhow::bail!(
            "{display} has a recovery key already, made {}: `atomos admin recovery-key --rotate` \
             replaces it",
            recovery.created.value
        );
    }
    free(file)?;
    let admin = acting(project, own)?;
    let key = RecoveryKey::generate().context("making the recovery key")?;
    let record = Recovery {
        key: key.public()?,
        created: today(),
    };
    let signature = record.made_by(own)?.to_string();
    // The register's act naming it judged before anything is written.
    let logging = crate::register::recovering(project, own, &record.key, output)?;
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
    crate::register::pended(logging.as_ref())?;
    let kept = put_in_place(project, (&original, changed), (&path, sealed), (file, &key))?;

    let mut summary = Summary::new("Recovery key made");
    printed(&mut summary, &key, kept.as_deref())?;
    summary.row(["Fingerprint", &record.key.fingerprint()]);
    summary.row(["Made by", &admin.name]);
    summary.row([
        "Vault",
        &format!("{}, encrypted to it as well", path.display()),
    ]);
    kept_safe(&mut summary, kept.is_some());
    output.summary(&summary);
    // Logged once the key is said: a register that is not written now
    // logs it at its next write, and the key is never lost to it.
    crate::register::listed(project, logging, output)
}

/// `atomos admin recovery-key --rotate`: the project's recovery key replaced
/// by a new one, vouched for by the administrator at the keyboard; the old
/// one kept under `rotated` with the day and who replaced it, so that what it
/// signed before is still read; the vault encrypted anew, to a new key of
/// its own, for the administrators and the new key -- what a copy of the old
/// key opens stops at today. Printed, or written to `file`.
///
/// # Errors
///
/// A project with no recovery key, a file named that is there, an
/// administrator who is none or whose key has expired, a vault whose
/// recipients differ from the list, or a file that cannot be written.
pub(crate) fn rotated(
    project: &Path,
    file: Option<&Path>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    replaceable(project, file)?;
    asking.ready(&vault::opening_asks(project))?;
    vault::asked_for_opening(project, asking)?;
    let own = vault::administrator_key(asking)?;
    rotated_with(project, &own, file, output)
}

/// The project whose file is `project`, read, and its recovery key: refused
/// where it has none to replace, or `file`, named for the new one, is
/// there.
///
/// # Errors
///
/// As said, or a project that does not read.
pub(crate) fn replaceable(
    project: &Path,
    file: Option<&Path>,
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
    free(file)?;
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
    file: Option<&Path>,
    output: &Output,
) -> Result<(), Error> {
    let display = project.display().to_string();
    let (before, recovery) = replaceable(project, file)?;
    let recovery = &recovery;
    let admin = acting(project, own)?;
    let old = atomos_config::schema::recovery::read(&display, recovery)?;
    let key = RecoveryKey::generate().context("making the recovery key")?;
    let record = Recovery {
        key: key.public()?,
        created: today(),
    };
    let signature = record.made_by(own)?.to_string();
    // The register's act naming it judged before anything is written.
    let logging = crate::register::recovering(project, own, &record.key, output)?;
    // The replacement linked to what the old key made: the uses that stand,
    // which nothing it signs after is taken for.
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
        let again =
            project::Vault::open(&sealed, opener).context("opening the vault encrypted anew")?;
        super::renew::alike(&opened, &again)?;
    }
    let held: Vec<(String, bool)> = rekeyed
        .names()
        .map(|entry| (entry.to_owned(), rekeyed.is_generated(entry)))
        .collect();
    crate::register::pended(logging.as_ref())?;
    let kept = put_in_place(project, (&original, changed), (&path, sealed), (file, &key))?;

    let mut summary = Summary::new("Recovery key replaced");
    printed(&mut summary, &key, kept.as_deref())?;
    summary.row(["Fingerprint", &record.key.fingerprint()]);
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
    kept_safe(&mut summary, kept.is_some());
    summary.section("To rotate, where the old key may have been seen");
    if held.is_empty() {
        summary.row(["", "nothing: the vault holds no entry"]);
    }
    for (entry, generated) in held {
        summary.row([entry.clone(), rotation(&entry, generated)]);
    }
    output.summary(&summary);
    // Logged once the key is said: a register that is not written now
    // logs it at its next write, and the key is never lost to it.
    crate::register::listed(project, logging, output)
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
    let recovery_key = typed(file, asking)?;
    let given = recovery_key.public()?;
    anyhow::ensure!(
        given == theirs.key,
        "this recovery key, {}, is not the project's, {}: nothing was changed",
        given.fingerprint(),
        theirs.key.fingerprint()
    );
    // Judged before anything is written: the register of a project without
    // a plane refuses a grant to another person, by the recovery key too, as
    // it has exactly one administrator (D-20261225-0852).
    crate::register::admissible(project, &entry.key)?;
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

/// The recovery key, read from `file` where one is named, and typed on the
/// terminal -- or, where nobody is there, read from standard input --
/// otherwise.
pub(crate) fn typed(file: Option<&Path>, asking: &Asking) -> Result<RecoveryKey, Error> {
    let written = if let Some(file) = file {
        SecretString::from(
            std::fs::read_to_string(file)
                .with_context(|| format!("reading the recovery key from {}", file.display()))?,
        )
    } else {
        asking.ready(&[TYPED])?;
        Asking::secret(TYPED)?
    };
    RecoveryKey::read(written.expose_secret()).context("reading the recovery key")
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

/// The project's file at `project` changed from `original` to `changed`,
/// and its vault at `path` to `sealed` -- each whole, or both as they were
/// -- with the printed `key` written to `file`, where one is named, first:
/// for its owner alone, never over another, and taken away again where
/// what names the key is not written, so that no file holds a key the
/// project does not name. Answers the file.
///
/// # Errors
///
/// The file is there, the project's file changed meanwhile, or a file that
/// cannot be written -- each with every file as it was.
fn put_in_place(
    project: &Path,
    (original, changed): (&str, String),
    (path, sealed): (&Path, String),
    (file, key): (Option<&Path>, &RecoveryKey),
) -> Result<Option<String>, Error> {
    let files = [
        Replacement {
            path: project.to_owned(),
            before: Some(original.to_owned()),
            after: Some(changed),
            mode: READABLE,
        },
        Replacement::of(path, Some(sealed), PRIVATE)?,
    ];
    let Some(file) = file else {
        applied(&files, MAKING)?;
        return Ok(None);
    };
    let printed = key.printed()?;
    let made = crate::material::keep_file(
        super::directory_of(file),
        &super::file_name(file),
        printed.expose_secret(),
        0o600,
    )?;
    anyhow::ensure!(
        made,
        "{} was made meanwhile: run this again, naming another file",
        file.display()
    );
    taken_back(applied(&files, MAKING), file)?;
    Ok(Some(file.display().to_string()))
}

/// `done`, and, where it failed, the key `file` written before it taken
/// away again.
///
/// # Errors
///
/// What failed, saying whether the file was taken away.
fn taken_back(done: Result<(), Error>, file: &Path) -> Result<(), Error> {
    let Err(error) = done else {
        return Ok(());
    };
    Err(match taken_away(file) {
        Ok(()) => error.context(format!(
            "{} was taken away again: it held a key the project does not name",
            file.display()
        )),
        Err(left) => error.context(format!(
            "and {} could not be taken away -- {}: it holds a key the project does not \
             name; take it away",
            file.display(),
            atomos_error::said(left.as_ref())
        )),
    })
}

/// The key in `summary`: where it was written, or -- where nowhere -- the
/// printed form, a row a line.
fn printed(summary: &mut Summary, key: &RecoveryKey, file: Option<&str>) -> Result<(), Error> {
    if let Some(file) = file {
        summary.row(["Written to".to_owned(), format!("{file}, for you alone")]);
        return Ok(());
    }
    let printed = key.printed()?;
    for (index, line) in printed.expose_secret().lines().enumerate() {
        summary.row([if index == 0 { "Key" } else { "" }, line]);
    }
    Ok(())
}

/// What to do with the key, said in `summary` -- `in_file` where it was
/// written to a file rather than shown.
fn kept_safe(summary: &mut Summary, in_file: bool) {
    summary.section("Keep it");
    summary.row([
        "Print it",
        if in_file {
            "from the file, and keep the paper where a safe keeps things; then take the file \
             away, or keep it as safely: atomos keeps the key nowhere else"
        } else {
            "and keep the paper where a safe keeps things: it is shown once, and atomos keeps it \
             nowhere -- not in the vault, not in the project"
        },
    ]);
    summary.row([
        "Use it",
        "`atomos admin add --recovery <name>` admits an administrator with it when none is \
         left; every use is recorded and said",
    ]);
}

/// The keys of the recovery key's block, in the order the reference writes
/// them.
const BLOCK: [&str; 5] = ["key", "created", "made", "used", "rotated"];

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
    asking.ready(&vault::opening_asks(project))?;
    vault::asked_for_opening(project, asking)?;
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
    let item = Value::mapping(vec![
        ("key", Value::text(&old.key.to_string())),
        ("created", Value::plain(&old.created.to_string())),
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
    use atomos_vault::administrator::{PrivateKey, Recovery, RecoveryKey, RecoveryUse};

    use super::{
        acknowledged_in, put_in_place, rotated_in, taken_back, used_in, vouched_in, with_block,
    };

    const PROJECT: &str = "name: office\n# the machines\nmachines:\n  - name: gw\n";

    fn record(created: &str) -> Recovery {
        Recovery {
            key: PrivateKey::generate()
                .and_then(|key| key.public())
                .expect("a key"),
            created: created.parse().expect("a day"),
        }
    }

    /// `source` with its recovery key vouched for by `by` with `signature`.
    fn made_in(source: &str, by: &str, signature: &str) -> Result<String, anyhow::Error> {
        let mut document = super::document(source)?;
        vouched_in(&mut document, by, signature)?;
        Ok(document.into_text())
    }

    #[test]
    fn a_recovery_key_is_written_at_the_end_and_vouched_for_again_in_place() {
        let first = record("2026-12-12");
        let written = with_block(PROJECT, &first, "ada", "ONE\nTWO\n").expect("written");
        assert_eq!(
            written,
            format!(
                "{PROJECT}\nrecovery:\n  key: {}\n  created: 2026-12-12\n  made:\n    by: ada\n    \
                 signature: |\n      ONE\n      TWO\n",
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
        let first = record("2026-12-12");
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
        let old = record("2026-06-01");
        let new = record("2026-12-12");
        let written = with_block(PROJECT, &old, "ada", "ONE\n").expect("written");
        let rotated =
            rotated_in(&written, &old, ("bert", &new), ("TWO\n", 0, "LINK\n")).expect("rotated");
        assert!(
            rotated.contains(&format!(
                "recovery:\n  key: {}\n  created: 2026-12-12\n  made:\n    by: bert\n    \
                 signature: |\n      TWO\n  rotated:\n    - key: {}\n      created: 2026-06-01\n      \
                 replaced: 2026-12-12\n      uses: 0\n      by: bert\n      signature: |\n        \
                 LINK\n",
                new.key, old.key
            )),
            "{rotated}"
        );
        let third = record("2026-12-20");
        let again =
            rotated_in(&rotated, &new, ("ada", &third), ("THREE\n", 2, "LINK\n")).expect("rotated");
        assert_eq!(again.matches("rotated:").count(), 1);
        assert!(
            again.contains(&format!(
                "        LINK\n    - key: {}\n      created: 2026-12-12\n      replaced: \
                 2026-12-20\n      uses: 2\n      by: ada\n",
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
    }

    #[test]
    fn a_key_file_is_never_written_over_and_taken_back_where_what_names_it_fails() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-recovery-taken-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = temporary.path().join("recovery.txt");
        taken_back(Ok(()), &file).expect("nothing failed");
        std::fs::write(&file, "a key").expect("written");
        let error =
            taken_back(Err(anyhow::anyhow!("the disk is full")), &file).expect_err("failed");
        let said = atomos_error::said(error.as_ref());
        assert!(
            said.contains("was taken away again") && said.contains("the disk is full"),
            "{said}"
        );
        assert!(!file.exists());
        // A file made meanwhile is never written over, and nothing else is
        // written either.
        std::fs::write(&file, "another's").expect("written");
        let project = temporary.path().join("atomos.project.yaml");
        let vault = temporary.path().join("atomos.project.vault");
        std::fs::write(&project, "name: office\n").expect("written");
        let key = RecoveryKey::generate().expect("a key");
        let error = put_in_place(
            &project,
            ("name: office\n", "name: changed\n".to_owned()),
            (&vault, "sealed".to_owned()),
            (Some(&file), &key),
        )
        .expect_err("refused");
        assert!(
            error.to_string().contains("was made meanwhile"),
            "{}",
            atomos_error::said(error.as_ref())
        );
        assert_eq!(std::fs::read_to_string(&file).expect("there"), "another's");
        assert_eq!(
            std::fs::read_to_string(&project).expect("there"),
            "name: office\n"
        );
        assert!(!vault.exists());
        std::fs::remove_file(&file).expect("taken away");
        // A directory where the file was is not taken away, and is said.
        std::fs::create_dir(&file).expect("in the way");
        let error =
            taken_back(Err(anyhow::anyhow!("the disk is full")), &file).expect_err("failed");
        assert!(
            atomos_error::said(error.as_ref()).contains("could not be taken away"),
            "{}",
            atomos_error::said(error.as_ref())
        );
    }
}
