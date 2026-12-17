// SPDX-License-Identifier: Apache-2.0

//! `atomos admin renew`: an administrator's key made anew before it expires,
//! or within [`GRACE`](administrator::GRACE) days after (Q-389).
//!
//! The new key is made under the passphrase of the old one, which signs the
//! entry of the new: the project's file names the new key and its days, and
//! keeps the old one under `renewed`, with that signature, so that the chain
//! from the person's admission to the key they hold now is checked link by
//! link. Every admission the person made of another is signed again with the
//! new key, over that entry as it is now. The vault is encrypted anew, to a
//! new key of its own, for the same administrators with the new key in place
//! of the old: a copy of it kept with the old key opens nothing written
//! after. Where the repository signs commits with the key's file, it goes on
//! signing with it, and is told so where it named another.
//!
//! One key serves every project a person administers (Q-349). The first
//! project renewed makes the new key and keeps the old one beside it, as
//! `<key>.previous`; renewing in each other project carries the new key
//! there, signed by the old one, which that project lists. The key before
//! goes at the next renewal.
//!
//! **Whole or not at all.** Everything is made and checked before the first
//! file is written: the new key, the project's file -- which reads, with the
//! renewal, as a project -- and the vault, opened again with the new key and
//! held entry by entry to the old. Then each file is written beside itself
//! and renamed over it, in an order that a failure undoes: what was written
//! before is put back as it was. The new key is kept as `<key>.renewing`
//! until it is in place, so that a run cut short between two renames -- the
//! power gone -- is finished by the next `atomos admin renew`, which finds
//! the project naming it.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_output::{Output, Summary};
use atomos_vault::administrator::{self, Administrator, PrivateKey, PublicKey};
use atomos_vault::project;
use secrecy::{ExposeSecret as _, SecretBox};

use super::{
    Recipient, admitted_in, directory_of, file_name, public_file, read, readable, recipients_of,
    recovery, renewed_in, same_recipients, today, unchanged, without_renewals,
};
use crate::vault::{self, Asking};

/// Where a new key waits until it is in place: `<key>.renewing`.
fn renewing_file(key: &Path) -> PathBuf {
    beside(key, ".renewing")
}

/// Where the key before is kept, for the other projects it is listed in:
/// `<key>.previous`.
fn previous_file(key: &Path) -> PathBuf {
    beside(key, ".previous")
}

/// `file`, with `suffix` after its name.
fn beside(file: &Path, suffix: &str) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// How a file a renewal changes is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// One anybody may read: the project's file, a public key.
    Readable,
    /// One its owner alone reads: a private key.
    Private,
    /// The project's vault.
    Vault,
}

/// One file a renewal changes: what it held -- nothing, where it was not
/// there -- and what it is to hold.
pub(super) struct Change {
    /// The file.
    path: PathBuf,
    /// How it is written.
    kind: Kind,
    /// What it held.
    before: Option<String>,
    /// What it is to hold.
    after: String,
}

impl Change {
    /// The file at `path`, as it is now, to hold `after`.
    pub(super) fn of(path: &Path, kind: Kind, after: String) -> Result<Self> {
        let before = match std::fs::read_to_string(path) {
            Ok(before) => Some(before),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", path.display()));
            }
        };
        Ok(Self {
            path: path.to_owned(),
            kind,
            before,
            after,
        })
    }
}

/// `contents` written at `path` as `kind` is -- beside it first, and renamed
/// over it -- or, for none, the file at `path` taken away.
pub(super) fn written(kind: Kind, path: &Path, contents: Option<&str>) -> Result<()> {
    let Some(contents) = contents else {
        return match std::fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(error).with_context(|| format!("taking {} away", path.display()))
            }
            _ => Ok(()),
        };
    };
    let (directory, name) = (directory_of(path), file_name(path));
    match kind {
        Kind::Readable => crate::material::replace_file(directory, &name, contents, 0o644),
        Kind::Private => crate::material::replace_file(directory, &name, contents, 0o600),
        Kind::Vault => vault::write_text(path, contents),
    }
}

/// What a run whose changes failed says: what it did not do, where every
/// file was put back, and how to go on, where not all were.
#[derive(Debug, Clone, Copy)]
pub(super) struct Undoing {
    /// What was not done, every file put back: "nothing was renewed".
    pub(super) nothing: &'static str,
    /// What to do where a file could not be put back.
    pub(super) again: &'static str,
}

/// What a renewal that fails says.
const RENEWAL: Undoing = Undoing {
    nothing: "nothing was renewed",
    again: "`atomos admin renew` run again finishes the renewal, or begins it anew",
};

/// Every one of `changes` made, in order, by `write` -- and, where one
/// fails, every one made before it undone, the last first, so that the files
/// say what they said before -- said as `undoing` says it.
///
/// # Errors
///
/// The change that failed, saying whether what was made before was put back.
pub(super) fn applied(
    changes: &[Change],
    undoing: Undoing,
    write: impl Fn(Kind, &Path, Option<&str>) -> Result<()>,
) -> Result<()> {
    for (done, change) in changes.iter().enumerate() {
        let Err(error) = write(change.kind, &change.path, Some(&change.after)) else {
            continue;
        };
        let not_undone: Vec<String> = changes[..done]
            .iter()
            .rev()
            .filter_map(|change| {
                write(change.kind, &change.path, change.before.as_deref())
                    .err()
                    .map(|failed| format!("{}: {failed:#}", change.path.display()))
            })
            .collect();
        if not_undone.is_empty() {
            return Err(error.context(format!(
                "{}: every file written before it says again what it said",
                undoing.nothing
            )));
        }
        return Err(error.context(format!(
            "and what was written before could not all be put back -- {}: {}",
            not_undone.join("; "),
            undoing.again
        )));
    }
    Ok(())
}

/// The key at `path`, opened with `passphrase`, where there is one.
///
/// # Errors
///
/// A file that cannot be read, or does not open with the passphrase.
fn opened_beside(path: &Path, passphrase: &SecretBox<str>) -> Result<Option<PrivateKey>> {
    let written = match std::fs::read_to_string(path) {
        Ok(written) => written,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    PrivateKey::read(&written, passphrase)
        .map(Some)
        .with_context(|| {
            format!(
                "opening {}, a key kept beside yours by a renewal, with your passphrase",
                path.display()
            )
        })
}

/// Which of the person's keys the project lists for them.
enum Listed {
    /// The key they hold: renewed now, to a new one.
    Current,
    /// The one a renewal cut short was putting in place: the project's file
    /// names it already, and the rest is finished.
    Renewing(PrivateKey),
    /// The one before theirs, which another project's renewal kept: the key
    /// they hold now is carried here, signed by it.
    Previous(PrivateKey),
}

/// The keys of the person at the keyboard, as they are kept: the one they
/// hold, and where they are there, the one before and one being put in
/// place.
struct Held {
    /// The key's file.
    file: PathBuf,
    /// The key held.
    current: PrivateKey,
    /// The key before, `<key>.previous`.
    previous: Option<PrivateKey>,
    /// A new key not in place yet, `<key>.renewing`.
    renewing: Option<PrivateKey>,
    /// The passphrase they are all under.
    passphrase: SecretBox<str>,
}

impl Held {
    /// Each opened with the passphrase -- asked, or kept from before in the
    /// command.
    fn opened(asking: &Asking) -> Result<Self> {
        let file = vault::key_file()?;
        let current = vault::administrator_key(asking)?;
        let passphrase = asking.key_passphrase()?;
        Ok(Self {
            previous: opened_beside(&previous_file(&file), &passphrase)?,
            renewing: opened_beside(&renewing_file(&file), &passphrase)?,
            file,
            current,
            passphrase,
        })
    }

    /// Which of them `entry`'s key is, if any.
    fn listing(&self, entry: &PublicKey) -> Result<Option<Listed>> {
        if *entry == self.current.public()? {
            return Ok(Some(Listed::Current));
        }
        if let Some(renewing) = &self.renewing
            && *entry == renewing.public()?
        {
            return Ok(Some(Listed::Renewing(renewing.clone())));
        }
        if let Some(previous) = &self.previous
            && *entry == previous.public()?
        {
            return Ok(Some(Listed::Previous(previous.clone())));
        }
        Ok(None)
    }

    /// Whether the key being put in place is in place already: a run cut
    /// short after the last rename, before it took `<key>.renewing` away.
    fn in_place(&self) -> Result<bool> {
        match &self.renewing {
            Some(renewing) => Ok(renewing.public()? == self.current.public()?),
            None => Ok(false),
        }
    }
}

/// `atomos admin renew`: the key of the person at the keyboard renewed in
/// the project whose file is `project` -- made anew where the project lists
/// the key they hold, carried there where it lists the one before, and
/// finished where a renewal was cut short.
///
/// With `forget_previous`, nothing is renewed: the key before, kept for the
/// person's other projects, is taken away -- refused where this project
/// still lists it, or a renewal here is unfinished.
///
/// # Errors
///
/// A key that is no administrator's of the project, one past the days it
/// renews itself on, a vault whose recipients differ from the list, or a
/// file that cannot be written -- each with every file as it was.
pub(crate) fn renew(
    project: &Path,
    forget_previous: bool,
    asking: &Asking,
    output: &Output,
) -> Result<()> {
    vault::asked_for_opening(project, asking)?;
    let held = Held::opened(asking)?;
    let read = read(project)?;
    let listed = &read.administrators;
    let (record, listing) = whose(project, listed, &held)?;
    let renewing = renewing_file(&held.file);
    if forget_previous {
        return forgotten(project, &held, &listing, output);
    }
    let path = vault::beside(project);
    let _lock = vault::locked(&path, vault::LOCK_WAIT)?;
    match listing {
        Listed::Current if held.in_place()? => {
            written(Kind::Private, &renewing, None)?;
            said(
                project,
                (&record, &record),
                "Renewal finished, which a run cut short began",
                &held.file,
                output,
            )
        }
        Listed::Current => {
            // A key left by a run cut short before the project named it was
            // never anybody's: it goes, and the renewal begins anew.
            written(Kind::Private, &renewing, None)?;
            let new = PrivateKey::generate().context("making the new key")?;
            let renewed = renewed(project, &read, &record, (&held.current, &new))?;
            let kept = new
                .written(&held.passphrase)
                .context("encrypting the new key")?;
            let mut changes = vec![Change::of(project, Kind::Readable, renewed.source)?];
            if let Some(vault) = renewed.vault {
                changes.push(Change::of(&path, Kind::Vault, vault)?);
            }
            changes.extend(put_in_place(&held, kept.expose_secret(), &new.public()?)?);
            // The new key, kept before anything names it: what finishes a
            // run cut short.
            crate::material::keep_file(
                directory_of(&renewing),
                &file_name(&renewing),
                kept.expose_secret(),
                0o600,
            )?;
            let done = unchanged(project, &renewed.original)
                .and_then(|()| applied(&changes, RENEWAL, written));
            let cleared = written(Kind::Private, &renewing, None);
            done?;
            cleared?;
            said(
                project,
                (&record, &renewed.next),
                "Key renewed",
                &held.file,
                output,
            )
        }
        Listed::Renewing(new) => {
            let mut changes = Vec::new();
            if owner(project, &read, &record)
                && let Some(vault) = finished_vault(project, &read, (&held.current, &new))?
            {
                changes.push(Change::of(&path, Kind::Vault, vault)?);
            }
            let reading = format!("reading {}", renewing.display());
            let kept = std::fs::read_to_string(&renewing).context(reading)?;
            changes.extend(put_in_place(&held, &kept, &new.public()?)?);
            applied(&changes, RENEWAL, written)?;
            written(Kind::Private, &renewing, None)?;
            said(
                project,
                (&record, &record),
                "Renewal finished, which a run cut short began",
                &held.file,
                output,
            )
        }
        Listed::Previous(previous) => {
            let renewed = renewed(project, &read, &record, (&previous, &held.current))?;
            let mut changes = vec![Change::of(project, Kind::Readable, renewed.source)?];
            if let Some(vault) = renewed.vault {
                changes.push(Change::of(&path, Kind::Vault, vault)?);
            }
            unchanged(project, &renewed.original)?;
            applied(&changes, RENEWAL, written)?;
            said(
                project,
                (&record, &renewed.next),
                "Key renewed here, as it was in another project",
                &held.file,
                output,
            )
        }
    }
}

/// The entry of `listed`, the administrators of the project whose file is
/// `project`, that names a key `held` holds, and which it is.
///
/// # Errors
///
/// None of them listed and admitted.
fn whose(
    project: &Path,
    listed: &[atomos_config::schema::administrators::Administrator],
    held: &Held,
) -> Result<(Administrator, Listed)> {
    let display = project.display().to_string();
    for entry in listed.iter().filter(|entry| entry.admitted.is_some()) {
        let record = atomos_config::schema::administrators::read(&display, entry)?;
        if let Some(listing) = held.listing(&record.key)? {
            return Ok((record, listing));
        }
    }
    anyhow::bail!(
        "your key, {}, is no administrator's of {display}, nor is one renewed before it: an \
         administrator admits it with `atomos admin add`",
        held.current.public()?.fingerprint()
    );
}

/// `atomos admin renew --forget-previous`: the key before `held`'s taken
/// away, once the project whose file is `project` lists the one held --
/// `listing` says which it lists.
///
/// # Errors
///
/// The project listing the key before, or a key being put in place; a file
/// that cannot be taken away.
fn forgotten(project: &Path, held: &Held, listing: &Listed, output: &Output) -> Result<()> {
    let previous = previous_file(&held.file);
    let unfinished = format!(
        "{} lists a key of yours other than the one you hold: `atomos admin renew` there first, \
         and then forget the key before",
        project.display()
    );
    anyhow::ensure!(
        matches!(listing, Listed::Current) && held.renewing.is_none(),
        unfinished
    );
    written(Kind::Private, &previous, None)?;
    let mut summary = Summary::new("Key before forgotten");
    summary.row(["Taken away", &previous.display().to_string()]);
    summary.row([
        "Left",
        "a project that still lists the key before is renewed there by another administrator \
         now: they remove you and admit you again",
    ]);
    output.summary(&summary);
    Ok(())
}

/// Whether `record`, an administrator of the project whose file is
/// `project` -- which reads as `read` -- holds `full`, and so the vault.
fn owner(project: &Path, read: &atomos_config::project::Project, record: &Administrator) -> bool {
    atomos_config::schema::administrators::owners(
        &project.display().to_string(),
        &read.administrators,
    )
    .iter()
    .any(|owner| owner.key == record.key)
}

/// What a renewal writes, made and checked.
struct Renewed {
    /// The project's file as it was read.
    original: String,
    /// The project's file, with the renewal.
    source: String,
    /// The vault, encrypted to the new key in place of the old -- an
    /// owner's alone, as no other right holds it (decision 0096).
    vault: Option<String>,
    /// The administrator's entry, with the new key.
    next: Administrator,
}

/// `record`, the entry of the person at the keyboard in the project whose
/// file is `project` -- which reads as `read` -- renewed from `old` to `new`:
/// the new entry signed by the old key, every admission the person made, and
/// the recovery key where they vouched for it, signed again by the new, and
/// the vault encrypted to the new key in place of the old -- all of it
/// checked, and nothing written.
///
/// # Errors
///
/// The old key past the days it renews itself on, a vault whose recipients
/// differ from the list, or a renewal that does not read as a project.
fn renewed(
    project: &Path,
    read: &atomos_config::project::Project,
    record: &Administrator,
    (old, new): (&PrivateKey, &PrivateKey),
) -> Result<Renewed> {
    let listed = &read.administrators;
    let display = project.display().to_string();
    let today = today();
    record.renews_on(today)?;
    let next = Administrator {
        name: record.name.clone(),
        key: new.public()?,
        created: today,
        expires: today.years_later(administrator::YEARS),
    };
    let original = crate::reading::hand_written(project)?;
    let signature = next.renewed_with(old)?.to_string();
    let mut source = renewed_in(&original, &record.name, record, &signature, &next)?;
    // Those the person admitted, admitted again by the new key, over their
    // entries as they are now: the old key signs nothing from today.
    for entry in listed {
        let admitter = entry.admitted.as_ref().map(|by| by.by.value.as_str());
        if admitter != Some(record.name.as_str()) || entry.name.value == record.name {
            continue;
        }
        let theirs = atomos_config::schema::administrators::read(&display, entry)?;
        let admission = theirs
            .admitted_by(new, &read.appointment(&display, entry)?)?
            .to_string();
        source = admitted_in(&source, &theirs.name, (&record.name, &admission), None)?;
        source = without_renewals(&source, &theirs.name)?;
    }
    // The recovery key, where the person vouched for it, vouched for again
    // by the new key.
    source = recovery::vouched_again(source, (project, read), &record.name, (&record.name, new))?;
    readable(project, &source)?;
    if !owner(project, read, record) {
        return Ok(Renewed {
            original,
            source,
            vault: None,
            next,
        });
    }
    let opened = vault::opened_with(project, old)?;
    let before = recipients_of(project, read)?;
    same_recipients(project, &opened, &before)?;
    let anchor = vault::anchor_for(project, &source)?;
    let vault = Some(rekeyed(
        &opened,
        (&before, &anchor),
        (&record.key, &next.key),
        new,
    )?);
    Ok(Renewed {
        original,
        source,
        vault,
        next,
    })
}

/// `opened`, encrypted to a new key of its own for `listed` -- the
/// administrators and the recovery key -- with `next` in place of `old`,
/// keeping `anchor`, opened again with `new` -- `next`'s private half -- and
/// each entry held to the old: its text.
///
/// # Errors
///
/// An entry that does not open, or one that opens as another.
fn rekeyed(
    opened: &project::Vault,
    (listed, anchor): (&[Recipient], &project::Anchor),
    (old, next): (&PublicKey, &PublicKey),
    new: &PrivateKey,
) -> Result<String> {
    let recipients: Vec<PublicKey> = listed
        .iter()
        .map(|each| {
            if each.key == *old {
                next.clone()
            } else {
                each.key.clone()
            }
        })
        .collect();
    let mut rekeyed = opened.rekeyed(&recipients)?;
    rekeyed.anchored(anchor)?;
    let written = rekeyed.written().context("sealing the vault")?;
    let again =
        project::Vault::open(&written, new).context("opening the vault with the new key")?;
    alike(opened, &again)?;
    Ok(written)
}

/// Refused where `again` does not hold every entry `before` holds, as it
/// holds it, and no other: a vault encrypted anew that lost or changed one.
pub(super) fn alike(before: &project::Vault, again: &project::Vault) -> Result<()> {
    let same_names = again.names().eq(before.names());
    anyhow::ensure!(
        same_names,
        "the vault encrypted anew holds other entries than it did"
    );
    for name in before.names() {
        let same = again.get(name)?.expose_secret() == before.get(name)?.expose_secret()
            && again.is_generated(name) == before.is_generated(name);
        anyhow::ensure!(
            same,
            "the entry {name:?} of the vault encrypted anew is another"
        );
    }
    Ok(())
}

/// The vault beside `project`, of a renewal cut short after the project's
/// file named the new key: none to write where it opens with `new`
/// already, and otherwise -- encrypted still to `old` -- encrypted to `new`
/// in its place.
///
/// # Errors
///
/// A vault neither key opens, or whose recipients differ from the list with
/// the old key in the new one's place.
fn finished_vault(
    project: &Path,
    read: &atomos_config::project::Project,
    (old, new): (&PrivateKey, &PrivateKey),
) -> Result<Option<String>> {
    if vault::opened_with(project, new).is_ok() {
        return Ok(None);
    }
    // The file names the new key and the vault the old: held to the file
    // with the old key in the new one's place.
    let mut opened = vault::opened_unanchored(project, old)?;
    let (was, is) = (old.public()?, new.public()?);
    let anchor = vault::anchor_now(project)?;
    let mut before_anchor = anchor.clone();
    let (now, then) = (is.fingerprint(), was.fingerprint());
    before_anchor.administrators.remove(&now);
    before_anchor.administrators.insert(then.clone());
    if before_anchor.founder.as_deref() == Some(now.as_str()) {
        before_anchor.founder = Some(then);
    }
    vault::held_to(project, &mut opened, &before_anchor)?;
    let before: Vec<Recipient> = recipients_of(project, read)?
        .into_iter()
        .map(|mut each| {
            if each.key == is {
                each.key = was.clone();
            }
            each
        })
        .collect();
    same_recipients(project, &opened, &before)?;
    rekeyed(&opened, (&before, &anchor), (&was, &is), new).map(Some)
}

/// The files that put the key `kept` -- whose public half is `public` -- in
/// place of the one `held` holds, which is kept as the key before: the key
/// itself last, so that once it is in place nothing is left to do.
///
/// # Errors
///
/// A file that cannot be read.
fn put_in_place(held: &Held, kept: &str, public: &PublicKey) -> Result<Vec<Change>> {
    let reading = format!("reading {}", held.file.display());
    let old = std::fs::read_to_string(&held.file).context(reading)?;
    Ok(vec![
        Change::of(&previous_file(&held.file), Kind::Private, old)?,
        Change::of(
            &public_file(&held.file),
            Kind::Readable,
            format!("{public}\n"),
        )?,
        Change::of(&held.file, Kind::Private, kept.to_owned())?,
    ])
}

/// What a renewal of `before` to `next` in the project whose file is
/// `project` did, said under `title`, with the repository told to sign with
/// the key's file where it signed with another.
///
/// # Errors
///
/// A repository's configuration that cannot be written.
fn said(
    project: &Path,
    (before, next): (&Administrator, &Administrator),
    title: &str,
    file: &Path,
    output: &Output,
) -> Result<()> {
    let mut summary = Summary::new(title);
    summary.row(["Name", &next.name]);
    summary.row(["Key", &file.display().to_string()]);
    summary.row(["Fingerprint", &next.key.fingerprint()]);
    summary.row([
        "Good",
        &format!("from {} to the day before {}", next.created, next.expires),
    ]);
    if before.key != next.key {
        summary.row([
            "Renewed from",
            &format!(
                "{}, good to the day before {}, which signed it",
                before.key.fingerprint(),
                before.expires
            ),
        ]);
        let owned = read(project).is_ok_and(|read| owner(project, &read, next));
        summary.row([
            "Vault".to_owned(),
            if owned {
                format!(
                    "{}, encrypted anew, to the new key in place of the old",
                    vault::beside(project).display()
                )
            } else {
                "not theirs: it is the owners' alone (decision 0096)".to_owned()
            },
        ]);
    }
    if let Some(config) = crate::git_signing::config_of_project(project)
        .ok()
        .filter(|config| crate::git_signing::configured_key(config).is_some())
    {
        crate::git_signing::configure(&config, file)?;
        summary.row(["Git signs with it", &config.display().to_string()]);
    }
    summary.section("Next");
    summary.row([
        "Commit".to_owned(),
        format!("{} and its vault, and push", project.display()),
    ]);
    summary.row([
        "Other projects".to_owned(),
        format!(
            "run `atomos admin renew` in each other project you administer: the key before, \
             kept as {}, signs it there; once each is, `atomos admin renew --forget-previous` \
             takes it away",
            previous_file(file).display()
        ),
    ]);
    output.summary(&summary);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::project::Vault;
    use secrecy::{ExposeSecret as _, SecretBox};

    use super::{Change, Kind, RENEWAL, alike, applied, beside, opened_beside, written};

    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-admin-renew-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// Three files, two there and one not, each to be changed.
    fn three(at: &Path) -> Vec<Change> {
        std::fs::write(at.join("one"), "one before").expect("written");
        std::fs::write(at.join("two"), "two before").expect("written");
        ["one", "two", "three"]
            .into_iter()
            .map(|name| {
                Change::of(&at.join(name), Kind::Readable, format!("{name} after")).expect("read")
            })
            .collect()
    }

    fn held(at: &Path) -> Vec<Option<String>> {
        ["one", "two", "three"]
            .into_iter()
            .map(|name| std::fs::read_to_string(at.join(name)).ok())
            .collect()
    }

    #[test]
    fn every_change_is_made_in_order_when_none_fails() {
        let at = directory();
        let changes = three(at.path());
        applied(&changes, RENEWAL, written).expect("applied");
        assert_eq!(
            held(at.path()),
            [
                Some("one after".to_owned()),
                Some("two after".to_owned()),
                Some("three after".to_owned())
            ]
        );
    }

    #[test]
    fn a_change_that_fails_leaves_every_file_as_it_was() {
        for failing in 0..3 {
            let at = directory();
            let changes = three(at.path());
            let writes = std::cell::Cell::new(0);
            let failed = applied(&changes, RENEWAL, |kind, path, contents| {
                writes.set(writes.get() + 1);
                if contents.is_some_and(|contents| contents.ends_with("after"))
                    && path.ends_with(["one", "two", "three"][failing])
                {
                    anyhow::bail!("the disk is full");
                }
                written(kind, path, contents)
            })
            .expect_err("failed");
            let said = atomos_journal::said(failed.as_ref());
            assert!(
                said.starts_with("nothing was renewed") && said.contains("the disk is full"),
                "{said}"
            );
            assert_eq!(
                held(at.path()),
                [
                    Some("one before".to_owned()),
                    Some("two before".to_owned()),
                    None
                ],
                "failing at {failing}"
            );
            assert_eq!(writes.get(), failing * 2 + 1);
        }
    }

    #[test]
    fn a_change_that_cannot_be_undone_is_said_with_how_to_finish() {
        let at = directory();
        let changes = three(at.path());
        let failed = applied(&changes, RENEWAL, |kind, path, contents| {
            if path.ends_with("three") || contents.is_some_and(|text| text.ends_with("before")) {
                anyhow::bail!("the disk is gone");
            }
            written(kind, path, contents)
        })
        .expect_err("failed");
        let said = atomos_journal::said(failed.as_ref());
        assert!(
            said.contains("could not all be put back")
                && said.contains("one: the disk is gone")
                && said.contains("`atomos admin renew` run again"),
            "{said}"
        );
    }

    #[test]
    fn a_file_is_written_as_its_kind_is_and_taken_away_for_nothing() {
        use std::os::unix::fs::PermissionsExt as _;

        let at = directory();
        let mode = |name: &str| {
            std::fs::metadata(at.path().join(name))
                .expect("there")
                .permissions()
                .mode()
                & 0o777
        };
        written(Kind::Private, &at.path().join("key"), Some("secret")).expect("written");
        written(Kind::Readable, &at.path().join("key.pub"), Some("public")).expect("written");
        written(
            Kind::Vault,
            &at.path().join("atomos.project.vault"),
            Some("v"),
        )
        .expect("written");
        assert_eq!(
            (mode("key"), mode("key.pub"), mode("atomos.project.vault")),
            (0o600, 0o644, 0o600)
        );
        written(Kind::Private, &at.path().join("key"), None).expect("taken away");
        written(Kind::Private, &at.path().join("key"), None).expect("not there, and so done");
        assert!(!at.path().join("key").exists());
        std::fs::create_dir(at.path().join("directory")).expect("made");
        assert!(written(Kind::Private, &at.path().join("directory"), None).is_err());
        assert!(Change::of(&at.path().join("directory"), Kind::Readable, String::new()).is_err());
        assert_eq!(
            beside(Path::new("/home/a/.ssh/id_atomos"), ".previous"),
            Path::new("/home/a/.ssh/id_atomos.previous")
        );
    }

    #[test]
    fn a_vault_encrypted_anew_is_held_to_every_entry_of_the_old() {
        let key = PrivateKey::generate().expect("a key");
        let public = [key.public().expect("public")];
        let with = |entries: &[(&str, &[u8], bool)]| {
            let mut vault = Vault::create(&public).expect("made");
            for (name, value, generated) in entries {
                let value = SecretBox::new(Box::new(value.to_vec()));
                if *generated {
                    vault.put_generated(name, &value).expect("put");
                } else {
                    vault.put(name, &value).expect("put");
                }
            }
            vault
        };
        let before = with(&[("isp", b"hunter2", false)]);
        alike(&before, &before.rekeyed(&public).expect("rekeyed")).expect("alike");
        let said = alike(&before, &with(&[("isp", b"hunter3", false)]))
            .expect_err("another value")
            .to_string();
        assert!(
            said.contains("\"isp\" of the vault encrypted anew is another"),
            "{said}"
        );
        assert!(alike(&before, &with(&[("isp", b"hunter2", true)])).is_err());
        let said = alike(&before, &with(&[("other", b"hunter2", false)]))
            .expect_err("other entries")
            .to_string();
        assert!(said.contains("holds other entries"), "{said}");
    }

    #[test]
    fn a_key_kept_beside_is_opened_with_the_passphrase_or_said() {
        let at = directory();
        let phrase = SecretBox::new(Box::from("a passphrase for a test"));
        let key = PrivateKey::generate().expect("a key");
        let file = at.path().join("id_atomos.previous");
        assert!(
            opened_beside(&file, &phrase)
                .expect("nothing there")
                .is_none()
        );
        std::fs::write(
            &file,
            key.written(&phrase).expect("written").expose_secret(),
        )
        .expect("written");
        let opened = opened_beside(&file, &phrase)
            .expect("opened")
            .expect("there");
        assert_eq!(
            opened.public().expect("public"),
            key.public().expect("public")
        );
        let other = SecretBox::new(Box::from("another passphrase of a test"));
        let said = format!("{:#}", opened_beside(&file, &other).expect_err("another"));
        assert!(
            said.contains("a key kept beside yours by a renewal"),
            "{said}"
        );
        std::fs::remove_file(&file).expect("taken away");
        std::fs::create_dir(&file).expect("a directory in its place");
        assert!(opened_beside(&file, &phrase).is_err());
    }
}
