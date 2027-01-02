// SPDX-License-Identifier: Apache-2.0

//! An entry a person took out of the vault that a departure left open
//! where it is still used: deleted again, it is said as it is kept, and
//! `atomos vault close` closes it for good, an act of its own (the
//! coordinator's ruling of 2027-01-01 on interdiff5's decision 1).

use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_output::{Output, Summary};
use atomos_vault::administrator::PrivateKey;
use atomos_vault::project;

use super::{
    Asking, OPENING, administrator_key, asked_for_opening, existing, guarded, names, read_vault,
};

/// Where the vault at `path` keeps the entry `entry` taken out
/// ([`project::Vault::remove`]), how many lines a departure left open of
/// it, read in the clear; `None` where it does not keep it so.
///
/// # Errors
///
/// A file that cannot be read, or no vault.
fn taken_out(path: &Path, entry: &str) -> Result<Option<usize>, Error> {
    let written = read_vault(path)?;
    let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
    if !sealed.removed().any(|(name, _)| name == entry) {
        return Ok(None);
    }
    Ok(Some(open_lines(sealed.left_open(), entry)))
}

/// How many lines of `record` a departure left open of the entry `entry`.
fn open_lines(record: &atomos_vault::departure::Record, entry: &str) -> usize {
    record
        .iter()
        .filter(|open| {
            matches!(
                &open.subject,
                atomos_vault::departure::Subject::Entry { name, .. } if name == entry
            )
        })
        .count()
}

/// `entry`, kept taken out of the vault at `path` already with `open`
/// lines a departure left open of it, said on `output` as it is left: what
/// is open of it, and the act that closes it ([`close`]).
pub(super) fn said_kept((path, entry): (&Path, &str), open: usize, output: &Output) {
    let mut summary = Summary::new("Nothing deleted");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", entry]);
    summary.row([
        "Kept",
        "sealed, out of sight, deleted already: it holds still where it is used",
    ]);
    summary.row([
        "Open",
        &format!("{open} line(s) a departure left open of it"),
    ]);
    summary.row([
        "Closes it",
        &format!(
            "`atomos vault close {entry}`, confirmed by its name, once it is used nowhere any \
             more"
        ),
    ]);
    output.summary(&summary);
}

/// Under the vault's guard, `entry` taken out of `vault` -- read as the
/// vault is open, so that another run or a deletion of a colleague's pulled
/// meanwhile is read too. One a person took out already is left as it is:
/// answers how many lines a departure left open of it, and `None` where it
/// was taken out now.
///
/// # Errors
///
/// None of the name in the vault, held or taken out.
pub(super) fn removed(
    vault: &mut project::Vault,
    entry: &str,
    config: &Path,
) -> Result<Option<usize>, Error> {
    if vault.remove(entry) {
        return Ok(None);
    }
    anyhow::ensure!(
        vault.removed().any(|(name, _)| name == entry),
        "the vault holds no entry called {entry:?}; `atomos vault list {}` says what it holds",
        config.display()
    );
    Ok(Some(open_lines(vault.open_things(), entry)))
}

/// Under the vault's guard, `entry` of `vault` closed for good by the
/// administrator `by` with their key `key` at `at`
/// ([`project::Vault::forget`]) -- read as the vault is open, so that an
/// entry set again or closed by another run after the check in the clear
/// is refused, never closed: answers how many lines it closed.
///
/// # Errors
///
/// An entry the vault no longer keeps taken out, a name that cannot end a
/// closed line, or a key that cannot sign: nothing is changed.
pub(super) fn forgotten(
    vault: &mut project::Vault,
    entry: &str,
    closer: (&PrivateKey, &str, u64),
) -> Result<usize, Error> {
    vault.forget(entry, closer)?.with_context(|| {
        format!(
            "{entry} is no longer kept taken out in the vault -- set again or closed meanwhile: \
             nothing was changed"
        )
    })
}

/// Close the entry `entry`, a person's taken out of the vault of the
/// project whose file is `project` already ([`delete`](super::delete)), as used nowhere
/// any more: an act of its own (the coordinator's ruling of 2027-01-01 on
/// interdiff5's decision 1), confirmed by its name -- typed by the person
/// at the terminal, or `named`, the name `--yes` was given -- which
/// destroys its sealed values and closes each line departures left open of
/// it, who closed it and when signed by the administrator's key and kept in
/// the vault's record ([`project::Vault::forget`]). `rehearsed`, it checks
/// what it can in the clear and says what it would do: nothing is asked,
/// nothing written.
///
/// # Errors
///
/// No entry of the name taken out, one held, a closing not confirmed, a
/// project that does not read, or a vault that cannot be opened or
/// written: nothing is changed.
pub(crate) fn close(
    project: &Path,
    entry: &str,
    (named, rehearsed): (Option<&str>, bool),
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let path = &existing(project)?;
    let Some(open) = taken_out(path, entry)? else {
        anyhow::ensure!(
            !names(path)?.iter().any(|name| name == entry),
            "{entry} is held in the vault: `atomos vault delete {entry}` takes it out, and only \
             an entry taken out is closed -- nothing was changed"
        );
        anyhow::bail!(
            "the vault keeps no entry called {entry:?} taken out; `atomos vault list` says what \
             it holds"
        );
    };
    if rehearsed {
        return said_rehearsed((path, entry), open, (named, asking), output);
    }
    closing_confirmed(
        (entry, open),
        named,
        (asking, |question: &str| {
            output.suspended(|| atomos_tui::confirm(question, entry))
        }),
    )?;
    asked_for_opening(project, asking)?;

    let route = output.route(format!("Close {entry} in {}", path.display()));
    let opening = route.add(OPENING);
    let ending = route.add(format!("Close entry {entry}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let (mut guard, mut vault) = route.run(opening, || guarded(project, asking))?;
    let key = administrator_key(asking)?;
    let by = owner_named(guard.project(), &key)?;
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let closed = route.run(ending, || forgotten(&mut vault, entry, (&key, &by, at)))?;
    route.run(writing, || guard.write(&vault))?;

    let mut summary = Summary::new("Entry closed");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", entry]);
    summary.row([
        "Gone",
        "for good, as used nowhere any more: its sealed values destroyed",
    ]);
    summary.row([
        "Closed",
        &format!("{closed} line(s) a departure left open of it"),
    ]);
    summary.row([
        "By",
        &format!(
            "{by}, on {}, signed with your key and kept in the vault's record",
            atomos_vault::administrator::Day::at(i64::try_from(at).unwrap_or(i64::MAX))
        ),
    ]);
    output.summary(&summary);
    Ok(())
}

/// What closing `entry`, kept taken out of the vault at `path` with `open`
/// lines a departure left open of it, would do, said on `output` -- once
/// the name `named` given to `--yes` is checked where nobody is asked:
/// nothing asked, nothing written.
///
/// # Errors
///
/// None or another name under `--yes`.
fn said_rehearsed(
    (path, entry): (&Path, &str),
    open: usize,
    (named, asking): (Option<&str>, &Asking),
    output: &Output,
) -> Result<(), Error> {
    if asking.yes() && named != Some(entry) {
        return Err(unconfirmed(entry, open));
    }
    let mut summary = Summary::new("Entry to close, nothing changed");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", entry]);
    summary.row(["Would", &format!("{}.", closing(entry, open))]);
    output.summary(&summary);
    Ok(())
}

/// The name the project whose file is `project` knows the owner by whose
/// key `key` is ([`crate::admin::departure::holders`], as a closing is read
/// back): who a closing says closed it -- or, where it names no owner by
/// that key, the key's fingerprint.
///
/// # Errors
///
/// A key without a public half, or a project that does not read.
fn owner_named(project: &Path, key: &PrivateKey) -> Result<String, Error> {
    let fingerprint = key.public()?.fingerprint();
    Ok(crate::admin::departure::holders(project)?
        .remove(&fingerprint)
        .unwrap_or(fingerprint))
}

/// What closing `entry` does, kept taken out with `open` lines a departure
/// left open of it: what its confirmation is asked with, and its refusal
/// says.
fn closing(entry: &str, open: usize) -> String {
    format!(
        "{entry} was deleted already and is kept sealed, out of sight, as it holds still where \
         it is used: closing it destroys its sealed value and ends the {open} line(s) a \
         departure left open of it, for good, signed as yours, and no departure lists it again"
    )
}

/// The refusal of closing `entry`, kept taken out with `open` lines a
/// departure left open of it, where its name did not confirm it.
fn unconfirmed(entry: &str, open: usize) -> Error {
    anyhow::anyhow!(
        "{}. Only where it is used nowhere any more, confirmed by its name: typed on a terminal, \
         or `atomos vault close {entry} --yes={entry}` -- nothing was changed",
        closing(entry, open)
    )
}

/// That closing `entry`, kept taken out with `open` lines a departure left
/// open of it, is confirmed by its name, as a machine's compartment is by
/// the machine's ([`confirmed_by_name`](super::confirmed_by_name)): typed by the person at the
/// terminal, whom `confirm` asks with the question it is given, or, where
/// nobody is asked, `named`, the name `--yes` was given.
///
/// # Errors
///
/// None or another name under `--yes`, nobody on a terminal to ask, or
/// another word typed: nothing is changed.
pub(super) fn closing_confirmed(
    (entry, open): (&str, usize),
    named: Option<&str>,
    (asking, confirm): (
        &Asking,
        impl FnOnce(&str) -> Result<bool, atomos_tui::Error>,
    ),
) -> Result<(), Error> {
    if asking.yes() {
        return match named {
            Some(given) if given == entry => Ok(()),
            _ => Err(unconfirmed(entry, open)),
        };
    }
    crate::admin::confirmation(
        confirm(&format!("{}.", closing(entry, open))),
        format!(
            "closing {entry} is confirmed by typing {entry} on a terminal, or with \
             --yes={entry}: nothing was changed"
        ),
    )
}
