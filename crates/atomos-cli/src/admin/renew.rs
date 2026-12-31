// SPDX-License-Identifier: Apache-2.0

//! `atomos key rotate administrator`: an administrator's key made anew before
//! it expires, or within [`GRACE`](administrator::GRACE) days after (Q-389).
//!
//! The new key is made under the passphrase of the old one, which signs the
//! entry of the new: the project's file names the new key and its days, and
//! keeps the old one under `renewed`, with that signature, so that the chain
//! from the person's admission to the key they hold now is checked link by
//! link. Every admission the person made of another is signed again with the
//! new key, over that entry as it is now, and so are the keys of the
//! person's seed where the entry names them (decision 0452). The vault is encrypted anew, to a
//! new key of its own, for the same administrators with the new key in place
//! of the old: a copy of it kept with the old key opens nothing written
//! after.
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
//! power gone -- is finished by the next `atomos key rotate administrator`,
//! which finds the project naming it.
//!
//! **The register last.** Where the project keeps an admission register
//! (decision 0379 item 15), the renewal is logged there once every file is
//! in place: one act, the new key granted to the same person with the same
//! rights in place of the old key, which it removes, signed by the old key,
//! now `<key>.previous` ([`crate::register::renewed`]). A run that stops
//! before leaves the register listing the old key unremoved; the next
//! `atomos key rotate administrator` finds that ([`crate::register::lags`])
//! and logs the renewal, signed by the key before, and renews nothing anew.
//! Until it has, `atomos key retire administrator` keeps the key before,
//! which that takes. The register's acts are logged with the seed the
//! vault keeps, which a key without `full` never opens (decision 0096): a
//! renewal of such a key the register lists is refused before anything is
//! written ([`crate::register::unlogged`]); an owner logging it is roadmap
//! row M18.65.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_config::schema::administrators::change::{self, Admission, Change};
use atomos_output::{Output, Summary, Verbatim};
use atomos_secret::SecretBox;
use atomos_vault::administrator::{self, Administrator, Day, PrivateKey, PublicKey};
use atomos_vault::project;
use atomos_yaml_edit::Replacement;

use super::{
    READABLE, Recipient, Undoing, applied, directory_of, file_name, public_file, read, readable,
    recipients, recovery, same_recipients, taken_away,
};
use crate::vault::{self, Asking, PRIVATE};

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

/// What a renewal that fails says.
const RENEWAL: Undoing = Undoing {
    nothing: "nothing was renewed",
    again: "`atomos key rotate administrator` run again finishes the renewal, or begins it \
            anew",
};

/// The key at `path`, opened with `passphrase`, where there is one.
///
/// # Errors
///
/// A file that cannot be read, or does not open with the passphrase.
fn opened_beside(path: &Path, passphrase: &SecretBox<str>) -> Result<Option<PrivateKey>, Error> {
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
    fn opened(asking: &Asking) -> Result<Self, Error> {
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
    fn listing(&self, entry: &PublicKey) -> Result<Option<Listed>, Error> {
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

    /// The public halves of the key held and of the one before it: what a
    /// renewal renews in the register.
    fn keys(&self) -> Result<Vec<PublicKey>, Error> {
        let mut keys = vec![self.current.public()?];
        if let Some(previous) = &self.previous {
            keys.push(previous.public()?);
        }
        Ok(keys)
    }

    /// Whether the key being put in place is in place already: a run cut
    /// short after the last rename, before it took `<key>.renewing` away.
    fn in_place(&self) -> Result<bool, Error> {
        match &self.renewing {
            Some(renewing) => Ok(renewing.public()? == self.current.public()?),
            None => Ok(false),
        }
    }
}

/// `atomos key rotate administrator`: the key of the person at the keyboard
/// renewed in the project whose file is `project` -- made anew where the
/// project lists the key they hold, carried there where it lists the one
/// before, and finished where a renewal was cut short.
///
/// With `forget_previous`, `atomos key retire administrator`, nothing is
/// renewed: the key before, kept for the person's other projects, is taken
/// away -- refused where this project still lists it, or a renewal here is
/// unfinished.
///
/// # Errors
///
/// A register lost, or its directory there beside no vault
/// ([`crate::register::writable`]), before anything is asked; one begun
/// with another vault, beside a vault whose seal is broken, or listing a
/// key that holds a right this version does not know
/// ([`crate::register::renewable`]), once the passphrase is typed and
/// before anything is written; a renewal by a key without `full` the
/// register lists ([`crate::register::unlogged`]), before anything is
/// written; a key that is no administrator's of the project, one past the
/// days it renews itself on, a vault whose recipients differ from the list,
/// or a file that cannot be written -- each with every file as it was.
pub(crate) fn renew(
    project: &Path,
    forget_previous: bool,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    // A register lost, or its directory beside no vault, refuses the
    // renewal before anything is asked or written, as it could not log it
    // (D-20261225-0413-3); taking the key before away renews nothing.
    if !forget_previous {
        crate::register::writable(project, output)?;
    }
    vault::asked_for_opening(project, asking)?;
    let held = Held::opened(asking)?;
    let read = read(project)?;
    let listed = &read.administrators;
    let (record, listing) = whose(project, listed, &held)?;
    let renewing = renewing_file(&held.file);
    if forget_previous {
        return forgotten(project, &held, &listing, output);
    }
    // The register read again from the vault the key opens, before
    // anything is written: whether a register was begun is its to say. It
    // logs no right this version does not know: a key holding one is
    // renewed by a version that knows it, and nothing is written.
    crate::register::renewable(project, (&held.current, &held.keys()?), output)?;
    // A key without `full` never opens the vault the register's seed is
    // kept in: a renewal the register would log is refused before anything
    // is written, as a key its holder put away would otherwise stay listed
    // (the coordinator's ruling of 2026-12-31, option (a)).
    if !owner(project, &read, &record)
        && let Some(old) = renewed_away(project, (&held, &listing), output)?
    {
        crate::register::unlogged(project, (crate::register::Unlogged::Renewal, &old), output)?;
    }
    let mut guard = vault::Guard::taken(project)?;
    match listing {
        Listed::Current if held.in_place()? || lagging(project, &held, output)? => {
            taken_away(&renewing)?;
            if let Some(previous) = &held.previous {
                crate::register::renewed(&mut guard, (previous, &held.current), output)?;
            }
            said(
                project,
                (&record, &record),
                "Renewal finished, which a run cut short began",
                &held.file,
                output,
            );
            Ok(())
        }
        Listed::Current => {
            // A key left by a run cut short before the project named it was
            // never anybody's: it goes, and the renewal begins anew.
            taken_away(&renewing)?;
            let new = PrivateKey::generate().context("making the new key")?;
            let renewed = renewed(&guard, &read, &record, (&held.current, &new))?;
            let kept = new
                .written(&held.passphrase)
                .context("encrypting the new key")?;
            let mut changes = renewed.replacements();
            let next = renewed.next;
            changes.extend(put_in_place(&held, kept.expose_secret(), &new.public()?)?);
            // The new key, kept before anything names it: what finishes a
            // run cut short.
            crate::material::keep_file(
                directory_of(&renewing),
                &file_name(&renewing),
                kept.expose_secret(),
                0o600,
            )?;
            let done = applied(&changes, RENEWAL);
            let cleared = taken_away(&renewing);
            done?;
            cleared?;
            guard.wrote(&changes);
            crate::register::renewed(&mut guard, (&held.current, &new), output)?;
            said(project, (&record, &next), "Key renewed", &held.file, output);
            Ok(())
        }
        Listed::Renewing(new) => {
            let mut changes = Vec::new();
            if owner(project, &read, &record)
                && let Some(vault) = finished_vault(&guard, &read, (&held.current, &new))?
            {
                changes.extend(vault.replacements());
            }
            let reading = format!("reading {}", renewing.display());
            let kept = std::fs::read_to_string(&renewing).context(reading)?;
            changes.extend(put_in_place(&held, &kept, &new.public()?)?);
            applied(&changes, RENEWAL)?;
            guard.wrote(&changes);
            taken_away(&renewing)?;
            crate::register::renewed(&mut guard, (&held.current, &new), output)?;
            said(
                project,
                (&record, &record),
                "Renewal finished, which a run cut short began",
                &held.file,
                output,
            );
            Ok(())
        }
        Listed::Previous(previous) => {
            let renewed = renewed(&guard, &read, &record, (&previous, &held.current))?;
            let changes = renewed.replacements();
            let next = renewed.next;
            applied(&changes, RENEWAL)?;
            guard.wrote(&changes);
            crate::register::renewed(&mut guard, (&previous, &held.current), output)?;
            said(
                project,
                (&record, &next),
                "Key renewed here, as it was in another project",
                &held.file,
                output,
            );
            Ok(())
        }
    }
}

/// The key the renewal `listing` says takes out of the register of the
/// project whose file is `project`, as [`renew`] goes on with it: the key
/// before, where a run cut short is finished; the one held, where it is
/// renewed now or a renewal cut short is put in place; the one before,
/// where another project's renewal is carried here. None where a run cut
/// short is finished and no key before is kept.
///
/// # Errors
///
/// A key whose public half cannot be had, and as [`lagging`].
fn renewed_away(
    project: &Path,
    (held, listing): (&Held, &Listed),
    output: &Output,
) -> Result<Option<PublicKey>, Error> {
    Ok(match listing {
        Listed::Current if held.in_place()? || lagging(project, held, output)? => {
            held.previous.as_ref().map(PrivateKey::public).transpose()?
        }
        Listed::Current | Listed::Renewing(_) => Some(held.current.public()?),
        Listed::Previous(previous) => Some(previous.public()?),
    })
}

/// Whether the register of the project whose file is `project` lags
/// behind a renewal its file holds: it still lists, unremoved, the key
/// before the one `held` holds -- a run cut short after the files were
/// written, which the next run finishes in the register, signed by the key
/// before -- as the vault, seen with the key `held` holds, tells
/// ([`crate::register::lags`]).
///
/// # Errors
///
/// A key before that cannot be read, and as [`crate::register::lags`].
fn lagging(project: &Path, held: &Held, output: &Output) -> Result<bool, Error> {
    match &held.previous {
        Some(previous) => {
            crate::register::lags(project, (&held.current, &previous.public()?), output)
        }
        None => Ok(false),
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
) -> Result<(Administrator, Listed), Error> {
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

/// `atomos key retire administrator`: the key before `held`'s taken
/// away, once the project whose file is `project` lists the one held --
/// `listing` says which it lists.
///
/// # Errors
///
/// The project listing the key before, or a key being put in place; a file
/// that cannot be taken away.
fn forgotten(project: &Path, held: &Held, listing: &Listed, output: &Output) -> Result<(), Error> {
    let previous = previous_file(&held.file);
    let unfinished = format!(
        "{} lists a key of yours other than the one you hold: `atomos key rotate \
         administrator` there first, and then retire the key before",
        project.display()
    );
    anyhow::ensure!(
        matches!(listing, Listed::Current) && held.renewing.is_none(),
        unfinished
    );
    let lags = format!(
        "the admission register beside {} lists the key before, which signs the renewal there: \
         `atomos key rotate administrator` finishes it first, and then retire the key before",
        project.display()
    );
    // Read from the vault the key held opens.
    anyhow::ensure!(!lagging(project, held, output)?, lags);
    taken_away(&previous)?;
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

/// What a renewal writes, made and checked under the vault's guard.
struct Renewed<'guard> {
    /// The project's file.
    project: &'guard Path,
    /// The project's file as it was read.
    original: String,
    /// The project's file, with the renewal.
    source: String,
    /// The vault, encrypted to the new key in place of the old -- an
    /// owner's alone, as no other right holds it (decision 0096).
    vault: Option<vault::Prepared<'guard>>,
    /// The administrator's entry, with the new key.
    next: Administrator,
}

impl Renewed<'_> {
    /// The project's file and -- an owner's -- its vault, as the renewal
    /// writes them.
    fn replacements(&self) -> Vec<Replacement> {
        let mut changes = vec![Replacement {
            path: self.project.to_owned(),
            before: Some(self.original.clone()),
            after: Some(self.source.clone()),
            mode: READABLE,
        }];
        changes.extend(self.vault.iter().flat_map(vault::Prepared::replacements));
        changes
    }
}

/// `record`, the entry of the person at the keyboard in the project whose
/// vault `guard` holds -- whose file reads as `read` -- renewed from `old`
/// to `new`: the new entry signed by the old key, every admission the person
/// made, and the recovery key where they vouched for it, signed again by the
/// new, and the vault encrypted to the new key in place of the old -- all of
/// it checked, and nothing written.
///
/// # Errors
///
/// The old key past the days it renews itself on, a vault whose recipients
/// differ from the list, or a renewal that does not read as a project.
fn renewed<'guard>(
    guard: &'guard vault::Guard,
    read: &atomos_config::project::Project,
    record: &Administrator,
    (old, new): (&PrivateKey, &PrivateKey),
) -> Result<Renewed<'guard>, Error> {
    let project = guard.project();
    let listed = &read.administrators;
    let display = project.display().to_string();
    let today = Day::today();
    record.renews_on(today)?;
    let next = Administrator {
        name: record.name.clone(),
        key: new.public()?,
        created: today,
        expires: today.years_later(administrator::YEARS),
    };
    let original = crate::reading::hand_written(project)?;
    let signature = next.renewed_with(old)?.to_string();
    // The keys of the person's seed, where the entry names them, vouched
    // for again by the new key: the proof is over the entry, which names
    // the new key from today (decision 0452).
    let seeded = match listed.iter().find(|entry| entry.name.value == record.name) {
        Some(entry) => atomos_config::schema::administrators::seeded(&display, entry)?,
        None => None,
    };
    let proof = seeded
        .map(|seeded| next.seeded_by(new, &seeded).map(|proof| proof.to_string()))
        .transpose()?;
    // Those the person admitted, admitted again by the new key, over their
    // entries as they are now: the old key signs nothing from today.
    let mut readmitted: Vec<(String, String)> = Vec::new();
    for entry in listed {
        let admitter = entry.admitted.as_ref().map(|by| by.by.value.as_str());
        if admitter != Some(record.name.as_str()) || entry.name.value == record.name {
            continue;
        }
        let theirs = atomos_config::schema::administrators::read(&display, entry)?;
        let admission = theirs
            .admitted_by(new, &read.appointment(&display, entry)?)?
            .to_string();
        readmitted.push((theirs.name, admission));
    }
    let mut changes = vec![Change::Renewed {
        name: &record.name,
        previous: record,
        next: &next,
        signature: &signature,
        proof: proof.as_deref(),
    }];
    for (name, admission) in &readmitted {
        changes.push(Change::Admitted {
            name,
            admission: Admission {
                by: &record.name,
                signature: admission,
                appointment: None,
            },
        });
        changes.push(Change::Unchained { name });
    }
    let source = change::changed(&original, &changes)?;
    // The recovery key, where the person vouched for it, vouched for again
    // by the new key.
    let source =
        recovery::vouched_again(source, (project, read), &record.name, (&record.name, new))?;
    readable(project, &source)?;
    if !owner(project, read, record) {
        return Ok(Renewed {
            project,
            original,
            source,
            vault: None,
            next,
        });
    }
    let opened = guard.opened_with(old)?;
    let before = recipients(project, read)?;
    same_recipients(project, &opened, &before)?;
    let anchor = vault::anchor_for(project, &source)?;
    let vault = Some(rekeyed(
        guard,
        &opened,
        (&before, &anchor),
        (&record.key, &next.key),
        new,
    )?);
    Ok(Renewed {
        project,
        original,
        source,
        vault,
        next,
    })
}

/// `opened`, encrypted to a new key of its own for `listed` -- the
/// administrators and the recovery key -- with `next` in place of `old`,
/// keeping `anchor`, sealed by `guard`, opened again with `new` -- `next`'s
/// private half -- and each entry held to the old.
///
/// # Errors
///
/// An entry that does not open, or one that opens as another.
fn rekeyed<'guard>(
    guard: &'guard vault::Guard,
    opened: &project::Vault,
    (listed, anchor): (&[Recipient], &project::Anchor),
    (old, next): (&PublicKey, &PublicKey),
    new: &PrivateKey,
) -> Result<vault::Prepared<'guard>, Error> {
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
    let sealed = guard.prepared(&rekeyed)?;
    let again =
        project::Vault::open(sealed.text(), new).context("opening the vault with the new key")?;
    alike(opened, &again)?;
    Ok(sealed)
}

/// Refused where `again` does not hold every entry `before` holds, as it
/// holds it -- every generation, its state and its value -- and no other:
/// a vault encrypted anew that lost or changed one.
pub(super) fn alike(before: &project::Vault, again: &project::Vault) -> Result<(), Error> {
    let same_names = again.names().eq(before.names());
    anyhow::ensure!(
        same_names,
        "the vault encrypted anew holds other entries than it did"
    );
    for name in before.names() {
        let generations = before.generations(name);
        let mut same = again.generations(name) == generations
            && again.is_generated(name) == before.is_generated(name);
        for kept in generations.map_or_else(Vec::new, |kept| kept.kept()) {
            same = same
                && atomos_cryptography::secret::equal_held(
                    &again.get_generation(name, kept.generation)?,
                    &before.get_generation(name, kept.generation)?,
                );
        }
        anyhow::ensure!(
            same,
            "the entry {name:?} of the vault encrypted anew is another"
        );
    }
    // And what it keeps of its own, compartment by compartment (Q-489).
    anyhow::ensure!(
        again.compartments().eq(before.compartments()),
        "the vault encrypted anew holds other compartments than it did"
    );
    for compartment in before.compartments() {
        anyhow::ensure!(
            atomos_cryptography::secret::equal_held(
                &again.compartment(compartment)?.bytes(),
                &before.compartment(compartment)?.bytes(),
            ),
            "the compartment {compartment} of the vault encrypted anew is another"
        );
    }
    Ok(())
}

/// The vault `guard` holds, of a renewal cut short after the project's
/// file named the new key: none to write where it opens with `new`
/// already, and otherwise -- encrypted still to `old` -- encrypted to `new`
/// in its place.
///
/// # Errors
///
/// A vault neither key opens, or whose recipients differ from the list with
/// the old key in the new one's place.
fn finished_vault<'guard>(
    guard: &'guard vault::Guard,
    read: &atomos_config::project::Project,
    (old, new): (&PrivateKey, &PrivateKey),
) -> Result<Option<vault::Prepared<'guard>>, Error> {
    if guard.opened_with(new).is_ok() {
        return Ok(None);
    }
    let project = guard.project();
    // The file names the new key and the vault the old: held to the file
    // with the old key in the new one's place.
    let mut opened = guard.opened_unanchored(old)?;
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
    let before: Vec<Recipient> = recipients(project, read)?
        .into_iter()
        .map(|mut each| {
            if each.key == is {
                each.key = was.clone();
            }
            each
        })
        .collect();
    same_recipients(project, &opened, &before)?;
    rekeyed(guard, &opened, (&before, &anchor), (&was, &is), new).map(Some)
}

/// The files that put the key `kept` -- whose public half is `public` -- in
/// place of the one `held` holds, which is kept as the key before: the key
/// itself last, so that once it is in place nothing is left to do.
///
/// # Errors
///
/// A file that cannot be read.
fn put_in_place(held: &Held, kept: &str, public: &PublicKey) -> Result<Vec<Replacement>, Error> {
    let reading = format!("reading {}", held.file.display());
    let old = std::fs::read_to_string(&held.file).context(reading)?;
    Ok(vec![
        Replacement::of(&previous_file(&held.file), Some(old), PRIVATE)?,
        Replacement::of(
            &public_file(&held.file),
            Some(format!("{public}\n")),
            READABLE,
        )?,
        Replacement::of(&held.file, Some(kept.to_owned()), PRIVATE)?,
    ])
}

/// What a renewal of `before` to `next` in the project whose file is
/// `project` did, said under `title`.
fn said(
    project: &Path,
    (before, next): (&Administrator, &Administrator),
    title: &str,
    file: &Path,
    output: &Output,
) {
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
    summary.section("Next");
    summary.row([
        "Commit".to_owned(),
        format!("{} and its vault, and push", project.display()),
    ]);
    summary.line(format!(
        "Rotate the key in each other project you administer -- the key before, kept as {}, \
         signs it there:",
        previous_file(file).display()
    ));
    summary.block(&Verbatim::new("atomos key rotate administrator"));
    summary.line("Once each is rotated, retire the key before:");
    summary.block(&Verbatim::new("atomos key retire administrator"));
    output.summary(&summary);
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_secret::{Buffer, SecretBox};
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::project::Vault;

    use super::{alike, beside, opened_beside};

    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-admin-renew-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    #[test]
    fn a_key_kept_beside_another_is_named_after_it() {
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
                let value = Buffer::from(*value);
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
        // What it keeps of its own, compartment by compartment (Q-489).
        let compartment = atomos_vault::compartment::Compartment::machine("gw").expect("a name");
        let kept = |vault: &mut Vault, value: &[u8]| {
            let mut body = atomos_vault::compartment::Body::default();
            body.put("passphrase", value).expect("put");
            vault.keep(&compartment, &body).expect("kept");
        };
        let mut before = with(&[("isp", b"hunter2", false)]);
        kept(&mut before, b"one");
        alike(&before, &before.rekeyed(&public).expect("rekeyed")).expect("alike");
        let said = alike(&before, &with(&[("isp", b"hunter2", false)]))
            .expect_err("no compartment")
            .to_string();
        assert!(said.contains("holds other compartments"), "{said}");
        let mut other = with(&[("isp", b"hunter2", false)]);
        kept(&mut other, b"two");
        let said = alike(&before, &other)
            .expect_err("another body")
            .to_string();
        assert!(
            said.contains("the compartment machines/gw of the vault encrypted anew is another"),
            "{said}"
        );
        // A rotation under way: every generation held, and its value.
        let rotating = |staged: &[u8]| {
            let mut vault = with(&[]);
            vault
                .put_made("made", &Buffer::from(b"one".as_slice()), 60)
                .expect("made");
            if !staged.is_empty() {
                vault
                    .stage("made", &Buffer::from(staged), 120)
                    .expect("staged");
            }
            vault
        };
        let before = rotating(b"two");
        alike(&before, &before.rekeyed(&public).expect("rekeyed")).expect("alike");
        assert!(alike(&before, &rotating(b"")).is_err(), "a generation lost");
        assert!(
            alike(&before, &rotating(b"three")).is_err(),
            "another value"
        );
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
