// SPDX-License-Identifier: Apache-2.0

//! The project's one recovery key (Q-384): `atomos init` makes it, `atomos
//! admin recovery-key` makes it for a project made before, and replaces it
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
//! The block is changed as text, line by line, as the administrators' list
//! is ([`super`]): what is written around it stays as it was.

use std::path::Path;

use anyhow::{Context as _, Result};
use atomos_output::{Output, Summary};
use atomos_vault::administrator::{
    Acknowledgement, PrivateKey, PublicKey, Recovery, RecoveryKey, RecoveryUse, Rotation, covered,
};
use atomos_vault::project;
use secrecy::ExposeSecret as _;

use super::renew::{Change, Kind, Undoing, applied, written};
use super::{
    RECOVERY, acting, admitted_in, admittee, checked_write, depth, field_of, read, readable,
    recipients_of, rotation, same_recipients, today, unchanged,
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

/// What an admission by the recovery key says where its files fail.
const ADMITTING: Undoing = Undoing {
    nothing: "nobody was admitted",
    again: "put the project's file and its vault back from the repository, and run it again",
};

/// `atomos admin recovery-key`: a recovery key for the project whose file
/// is `project`, made before it had one -- vouched for by the administrator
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
) -> Result<()> {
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
) -> Result<()> {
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
    let original = crate::reading::hand_written(project)?;
    let changed = with_block(&original, &record, &admin.name, &signature);
    let path = vault::beside(project);
    let _lock = vault::locked(&path, vault::LOCK_WAIT)?;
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
) -> Result<()> {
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
) -> Result<(
    atomos_config::project::Project,
    atomos_config::schema::recovery::Recovery,
)> {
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
) -> Result<()> {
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
) -> Result<()> {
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
    readable(project, &changed)?;
    if appointment.rights.is_full() {
        opened.admit(&entry.key)?;
    }
    opened.anchored(&vault::anchor_for(project, &changed)?)?;
    let sealed = opened.written().context("sealing the vault")?;
    let files = [
        Change::of(project, Kind::Readable, changed)?,
        Change::of(&path, Kind::Vault, sealed)?,
    ];
    unchanged(project, &original)?;
    applied(&files, ADMITTING, written)?;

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
pub(crate) fn typed(file: Option<&Path>, asking: &Asking) -> Result<RecoveryKey> {
    let written = if let Some(file) = file {
        secrecy::SecretString::from(
            std::fs::read_to_string(file)
                .with_context(|| format!("reading the recovery key from {}", file.display()))?,
        )
    } else {
        asking.ready(&[TYPED])?;
        let asked = Asking::secret(TYPED)?;
        secrecy::SecretString::from(asked.expose_secret().to_owned())
    };
    RecoveryKey::read(written.expose_secret()).context("reading the recovery key")
}

/// Refused where `file`, named to write the recovery key to, is there:
/// nothing is written over, and nothing is made before that is known.
///
/// # Errors
///
/// The file is there.
pub(crate) fn free(file: Option<&Path>) -> Result<()> {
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
) -> Result<Option<String>> {
    let files = [
        Change::of(project, Kind::Readable, changed)?,
        Change::of(path, Kind::Vault, sealed)?,
    ];
    unchanged(project, original)?;
    let Some(file) = file else {
        applied(&files, MAKING, written)?;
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
    taken_back(applied(&files, MAKING, written), file)?;
    Ok(Some(file.display().to_string()))
}

/// `done`, and, where it failed, the key `file` written before it taken
/// away again.
///
/// # Errors
///
/// What failed, saying whether the file was taken away.
fn taken_back(done: Result<()>, file: &Path) -> Result<()> {
    let Err(error) = done else {
        return Ok(());
    };
    Err(match written(Kind::Private, file, None) {
        Ok(()) => error.context(format!(
            "{} was taken away again: it held a key the project does not name",
            file.display()
        )),
        Err(left) => error.context(format!(
            "and {} could not be taken away -- {}: it holds a key the project does not \
             name; take it away",
            file.display(),
            atomos_journal::said(left.as_ref())
        )),
    })
}

/// The key in `summary`: where it was written, or -- where nowhere -- the
/// printed form, a row a line.
fn printed(summary: &mut Summary, key: &RecoveryKey, file: Option<&str>) -> Result<()> {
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

/// The lines of the `recovery:` block of `lines`: the index of its key's line
/// and of the line after its last.
fn block_of(lines: &[&str]) -> Option<(usize, usize)> {
    let start = lines
        .iter()
        .position(|line| line.trim_end() == "recovery:")?;
    let end = lines[start + 1..]
        .iter()
        .position(|line| !line.trim().is_empty() && !line.starts_with([' ', '#', '-']))
        .map_or(lines.len(), |after| start + 1 + after);
    // Blank lines and comments after the block are the next block's.
    let mut end = end;
    while end > start + 1 && {
        let line = lines[end - 1].trim();
        line.is_empty() || line.starts_with('#')
    } {
        end -= 1;
    }
    Some((start, end))
}

/// How deep the fields of the block `(start, end)` of `lines` stand.
fn fields_depth(lines: &[&str], (start, end): (usize, usize)) -> usize {
    lines[start + 1..end]
        .iter()
        .find(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .map_or(2, |line| depth(line))
}

/// The lines of `made`, under a block whose fields stand `field` deep.
fn made_lines(field: &str, by: &str, signature: &str) -> Vec<String> {
    let mut lines = vec![
        format!("{field}made:"),
        format!("{field}  by: {by}"),
        format!("{field}  signature: |"),
    ];
    lines.extend(signature.lines().map(|line| format!("{field}    {line}")));
    lines
}

/// `source` with a `recovery:` block at its end, for `record`, vouched for
/// by `by` with `signature`.
fn with_block(source: &str, record: &Recovery, by: &str, signature: &str) -> String {
    let mut lines: Vec<String> = source.lines().map(str::to_owned).collect();
    if lines.last().is_some_and(|line| !line.trim().is_empty()) {
        lines.push(String::new());
    }
    lines.push("recovery:".to_owned());
    lines.push(format!("  key: {}", record.key));
    lines.push(format!("  created: {}", record.created));
    lines.extend(made_lines("  ", by, signature));
    lines.join("\n") + "\n"
}

/// The block of `source`, and how deep its fields stand.
fn found(lines: &[&str]) -> Result<((usize, usize), usize)> {
    let block = block_of(lines).context("the project's file has no recovery key")?;
    Ok((block, fields_depth(lines, block)))
}

/// `lines` with the range `(at, end)` replaced by `with`.
fn spliced(lines: &[&str], (at, end): (usize, usize), with: Vec<String>) -> String {
    let mut out: Vec<String> = lines[..at].iter().map(|line| (*line).to_owned()).collect();
    out.extend(with);
    out.extend(lines[end..].iter().map(|line| (*line).to_owned()));
    out.join("\n") + "\n"
}

/// The range of the field `key` of the block, its trailing blank lines left
/// after it.
fn field_range(
    lines: &[&str],
    block: (usize, usize),
    depth_of_fields: usize,
    key: &str,
) -> Result<(usize, usize)> {
    let (at, mut end) = field_of(lines, block, depth_of_fields, key)
        .with_context(|| format!("the project's recovery key has no {key}"))?;
    while end > at + 1 && lines[end - 1].trim().is_empty() {
        end -= 1;
    }
    Ok((at, end))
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
) -> Result<String> {
    use atomos_config::schema::recovery as schema;

    let Some(recovery) = &read.recovery else {
        return Ok(source);
    };
    let display = project.display().to_string();
    let lines: Vec<&str> = source.lines().collect();
    let (block, depth_of_fields) = found(&lines)?;
    let field = " ".repeat(depth_of_fields);
    let mut edits = Vec::new();
    if recovery.made.by.value == whose {
        let record = schema::read(&display, recovery)?;
        edits.push((
            field_range(&lines, block, depth_of_fields, "made")?,
            made_lines(&field, by, &record.made_by(key)?.to_string()),
        ));
    }
    let deeper = depth_of_fields + 4;
    let statements = schema::rotations(&display, recovery)?;
    for ((item, rotated), rotation) in listed(&lines, block, depth_of_fields, "rotated")
        .into_iter()
        .zip(&recovery.rotated)
        .zip(statements)
    {
        if rotated.by.value == whose {
            let indent = " ".repeat(deeper);
            edits.push((
                field_of(&lines, item, deeper, "by").context("a replacement with no `by`")?,
                vec![format!("{indent}by: {by}")],
            ));
            edits.push((
                field_of(&lines, item, deeper, "signature").context("a replacement unsigned")?,
                signed_lines(&indent, &rotation.signed_by(key)?.to_string()),
            ));
        }
    }
    let read_uses = schema::uses(&display, recovery)?;
    for ((item, used), (record, _)) in listed(&lines, block, depth_of_fields, "used")
        .into_iter()
        .zip(&recovery.used)
        .zip(read_uses)
    {
        let Some(acknowledged) = used.acknowledged.as_ref().filter(|it| it.by.value == whose)
        else {
            continue;
        };
        let range =
            field_of(&lines, item, deeper, "acknowledged").context("an acknowledgement unread")?;
        if by != whose {
            edits.push((range, Vec::new()));
            continue;
        }
        let signature = Acknowledgement {
            used: record,
            because: acknowledged.because.value.clone(),
        }
        .signed_by(key)?;
        edits.push((
            field_of(&lines, range, deeper + 2, "signature")
                .context("an acknowledgement unsigned")?,
            signed_lines(&" ".repeat(deeper + 2), &signature.to_string()),
        ));
    }
    Ok(edited(&lines, edits))
}

/// The lines of a field `signature` holding `armoured`, standing at
/// `indent`.
fn signed_lines(indent: &str, armoured: &str) -> Vec<String> {
    let mut lines = vec![format!("{indent}signature: |")];
    lines.extend(armoured.lines().map(|line| format!("{indent}  {line}")));
    lines
}

/// The items of the list `key` of the block, each one's range: none where
/// there is no such list.
fn listed(
    lines: &[&str],
    block: (usize, usize),
    depth_of_fields: usize,
    key: &str,
) -> Vec<(usize, usize)> {
    let Ok((at, end)) = field_range(lines, block, depth_of_fields, key) else {
        return Vec::new();
    };
    let starts: Vec<usize> = (at + 1..end)
        .filter(|index| {
            depth(lines[*index]) == depth_of_fields + 4
                && lines[*index].trim_start().starts_with("- ")
        })
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(number, start)| (*start, starts.get(number + 1).copied().unwrap_or(end)))
        .collect()
}

/// `lines` with each of `edits` -- a range, and what stands there in its
/// place -- made, the last first so that the ranges before stay where they
/// are.
fn edited(lines: &[&str], mut edits: Vec<((usize, usize), Vec<String>)>) -> String {
    edits.sort_by_key(|((at, _), _)| std::cmp::Reverse(*at));
    let mut out: Vec<String> = lines.iter().map(|line| (*line).to_owned()).collect();
    for ((at, end), with) in edits {
        out.splice(at..end, with);
    }
    out.join("\n") + "\n"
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
) -> Result<String> {
    let lines: Vec<&str> = source.lines().collect();
    let (block, depth_of_fields) = found(&lines)?;
    let (start, mut end) = listed(&lines, block, depth_of_fields, "used")
        .get(index)
        .copied()
        .context("no such use of the recovery key")?;
    while end > start + 1 && lines[end - 1].trim().is_empty() {
        end -= 1;
    }
    let indent = " ".repeat(depth_of_fields + 4);
    let mut item = vec![
        format!("{indent}acknowledged:"),
        format!("{indent}  by: {by}"),
        format!("{indent}  because: '{}'", because.replace('\'', "''")),
    ];
    item.extend(signed_lines(&format!("{indent}  "), signature));
    Ok(spliced(&lines, (end, end), item))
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
) -> Result<()> {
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

/// `source` with the recovery key vouched for by `by` with `signature`, in
/// place of whoever vouched for it before: what a removal or a renewal of
/// that administrator makes of it.
///
/// # Errors
///
/// A file with no recovery key, or one with no `made`.
fn made_in(source: &str, by: &str, signature: &str) -> Result<String> {
    let lines: Vec<&str> = source.lines().collect();
    let (block, depth_of_fields) = found(&lines)?;
    let range = field_range(&lines, block, depth_of_fields, "made")?;
    let field = " ".repeat(depth_of_fields);
    Ok(spliced(&lines, range, made_lines(&field, by, signature)))
}

/// `source` with `used`, signed by the recovery key with `signature`, at the
/// end of the block's `used` -- begun where there is none.
///
/// # Errors
///
/// A file with no recovery key.
fn used_in(source: &str, used: &RecoveryUse, signature: &str) -> Result<String> {
    let lines: Vec<&str> = source.lines().collect();
    let (block, depth_of_fields) = found(&lines)?;
    let field = " ".repeat(depth_of_fields);
    let mut item = vec![
        format!("{field}  - on: {}", used.on),
        format!("{field}    admitted: {}", used.admitted),
        format!("{field}    fingerprint: {}", used.fingerprint),
        format!("{field}    admission: {}", used.admission),
        format!("{field}    signature: |"),
    ];
    item.extend(signature.lines().map(|line| format!("{field}      {line}")));
    let at = if let Ok((_, end)) = field_range(&lines, block, depth_of_fields, "used") {
        end
    } else {
        item.insert(0, format!("{field}used:"));
        block.1
    };
    Ok(spliced(&lines, (at, at), item))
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
) -> Result<String> {
    let lines: Vec<&str> = source.lines().collect();
    let (block, depth_of_fields) = found(&lines)?;
    let field = " ".repeat(depth_of_fields);
    let mut item = vec![
        format!("{field}  - key: {}", old.key),
        format!("{field}    created: {}", old.created),
        format!("{field}    replaced: {}", new.created),
        format!("{field}    uses: {uses}"),
        format!("{field}    by: {by}"),
    ];
    item.extend(signed_lines(&format!("{field}    "), linked));
    let source = if let Ok((_, end)) = field_range(&lines, block, depth_of_fields, "rotated") {
        spliced(&lines, (end, end), item)
    } else {
        item.insert(0, format!("{field}rotated:"));
        spliced(&lines, (block.1, block.1), item)
    };
    let mut source = source;
    for (key, value) in [
        ("key", new.key.to_string()),
        ("created", new.created.to_string()),
    ] {
        let lines: Vec<&str> = source.lines().collect();
        let (block, _) = found(&lines)?;
        let (at, _) = field_range(&lines, block, depth_of_fields, key)?;
        source = spliced(&lines, (at, at + 1), vec![format!("{field}{key}: {value}")]);
    }
    made_in(&source, by, signature)
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{PrivateKey, Recovery, RecoveryKey, RecoveryUse};

    use super::{
        acknowledged_in, block_of, made_in, put_in_place, rotated_in, taken_back, used_in,
        with_block,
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

    #[test]
    fn a_recovery_key_is_written_at_the_end_and_vouched_for_again_in_place() {
        let first = record("2026-12-12");
        let written = with_block(PROJECT, &first, "ada", "ONE\nTWO\n");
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
        // A block followed by another keeps what follows.
        let followed = format!("{written}\n# after\nsites: []\n");
        let again = made_in(&followed, "bert", "THREE\n").expect("vouched for");
        assert!(
            again.ends_with("      THREE\n\n# after\nsites: []\n"),
            "{again}"
        );
        // Blank lines after the block are left where they are.
        let spaced = format!("{written}\n\nsites: []\n");
        let again = made_in(&spaced, "bert", "THREE\n").expect("vouched for");
        assert!(again.ends_with("      THREE\n\n\nsites: []\n"), "{again}");
        assert!(made_in(PROJECT, "bert", "X").is_err());
        assert!(made_in("recovery:\n  key: k\n", "bert", "X").is_err());
        // A file that ends in a blank line gets no second one.
        let blank = with_block("name: office\n\n", &first, "ada", "ONE\n");
        assert!(blank.starts_with("name: office\n\nrecovery:\n"), "{blank}");
        assert_eq!(block_of(&["recovery:", "", "# end"]), Some((0, 1)));
    }

    #[test]
    fn a_use_is_recorded_at_the_end_of_used_begun_where_there_is_none() {
        let first = record("2026-12-12");
        let written = with_block("recovery: []\n", &first, "ada", "ONE\n");
        assert!(
            written.starts_with("recovery: []\n\nrecovery:\n"),
            "{written}"
        );
        let written = with_block(PROJECT, &first, "ada", "ONE\n");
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
        // Acknowledged, in the use's own record, its reason quoted.
        let acknowledged =
            acknowledged_in(&twice, 0, ("carl", "it's right"), "ACK\n").expect("acknowledged");
        assert!(
            acknowledged.contains(
                "        USED\n      acknowledged:\n        by: carl\n        because: 'it''s \
                 right'\n        signature: |\n          ACK\n    - on:"
            ),
            "{acknowledged}"
        );
        let last = acknowledged_in(&format!("{twice}\n"), 1, ("carl", "x"), "ACK\n")
            .expect("acknowledged");
        // Before the blank line that ends the use, which stays after it.
        assert!(last.ends_with("          ACK\n\n"), "{last}");
        // A use with a blank line after it, before the next: acknowledged
        // before the blank line.
        let second = twice.rfind("    - on:").expect("two uses");
        let spaced = format!("{}\n{}", &twice[..second], &twice[second..]);
        let between = acknowledged_in(&spaced, 0, ("carl", "x"), "ACK\n").expect("acknowledged");
        assert!(between.contains("          ACK\n\n    - on:"), "{between}");
        assert!(acknowledged_in(&twice, 2, ("carl", "x"), "ACK\n").is_err());
        assert_eq!(twice.matches("used:").count(), 1);
        // A use is recorded before the blank lines between `used` and the
        // field after it.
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
        let written = with_block(PROJECT, &old, "ada", "ONE\n");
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
        let said = atomos_journal::said(error.as_ref());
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
            atomos_journal::said(error.as_ref())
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
            atomos_journal::said(error.as_ref()).contains("could not be taken away"),
            "{}",
            atomos_journal::said(error.as_ref())
        );
    }
}
