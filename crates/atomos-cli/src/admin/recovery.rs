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
//! The block is changed by the configuration editor, as the
//! administrators' list is ([`super`]): what is written around it stays as
//! it was.

use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_config::edit::Replacement;
use atomos_config::schema::administrators::change::{self, Admission, Change};
use atomos_output::{Output, Summary};
use atomos_secret::SecretString;
use atomos_vault::administrator::{
    Acknowledgement, Day, PrivateKey, PublicKey, Recovery, RecoveryKey, RecoveryUse, Rotation,
    covered,
};
use atomos_vault::project;

use super::{
    ADMITTING, PRIVATE, READABLE, RECOVERY, Undoing, acting, admittee, applied, checked_write,
    read, readable, recipients_of, rotation, same_recipients, taken_away, together,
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
        created: Day::today(),
    };
    let signature = record.made_by(own)?.to_string();
    let original = crate::reading::hand_written(project)?;
    let changed = change::changed(
        &original,
        &[Change::RecoveryMade {
            record: &record,
            by: &admin.name,
            signature: &signature,
        }],
    )?;
    let path = vault::beside(project);
    let _lock = vault::locked(&path, vault::LOCK_WAIT, &atomos_monotonic::Monotonic)?;
    let mut opened = vault::opened_with(project, own)?;
    same_recipients(project, &opened, &recipients_of(project, &before)?)?;
    readable(project, &changed)?;
    opened.admit(&record.key)?;
    opened.anchored(&vault::anchor_for(project, &changed)?)?;
    let sealed = opened.written().context("sealing the vault")?;
    project::Vault::open(&sealed, key.key()).context("opening the vault with the new key")?;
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
    Ok(())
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
        created: Day::today(),
    };
    let signature = record.made_by(own)?.to_string();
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
    let changed = change::changed(
        &original,
        &[Change::RecoveryRotated {
            old: &old,
            new: &record,
            by: &admin.name,
            signature: &signature,
            uses: read_uses.len(),
            link: &linked,
        }],
    )?;
    let path = vault::beside(project);
    let _lock = vault::locked(&path, vault::LOCK_WAIT, &atomos_monotonic::Monotonic)?;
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
    Ok(())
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
    let path = vault::beside(project);
    let _lock = vault::locked(&path, vault::LOCK_WAIT, &atomos_monotonic::Monotonic)?;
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

/// `source`, the project's file that reads as `read`, with what `whose`
/// signed of its recovery key signed again: by `by` with `key`, where they
/// removed `whose` -- the voucher and each replacement; their
/// acknowledgements are withdrawn with them, and the uses said again -- or
/// by `whose` themselves, their key renewed, every one of them.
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
    let mut acknowledgements = Vec::new();
    for (index, (used, (record, _))) in recovery.used.iter().zip(read_uses).enumerate() {
        let Some(acknowledged) = used.acknowledged.as_ref().filter(|it| it.by.value == whose)
        else {
            continue;
        };
        // Withdrawn with the one removed; signed anew by one renewed.
        let signature = if by == whose {
            let signed = Acknowledgement {
                used: record,
                because: acknowledged.because.value.clone(),
            }
            .signed_by(key)?;
            Some(signed.to_string())
        } else {
            None
        };
        acknowledgements.push((index, signature));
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
        acknowledgements
            .iter()
            .map(|(index, signature)| match signature {
                Some(signature) => Change::AcknowledgementSigned {
                    index: *index,
                    signature,
                },
                None => Change::AcknowledgementWithdrawn { index: *index },
            }),
    );
    Ok(change::changed(&source, &changes)?)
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
    let changed = change::changed(
        &original,
        &[Change::UseAcknowledged {
            index,
            by: &admin.name,
            because,
            signature: &signature.to_string(),
        }],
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

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::RecoveryKey;

    use super::{put_in_place, taken_back};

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
