// SPDX-License-Identifier: Apache-2.0

//! What an admission appoints an administrator to ([decision 0096]): the
//! rights of atomos's fixed catalogue, as `--right` names them, written into
//! the project's file and signed with the admission -- and `atomos admin
//! set`, an owner appointing an administrator anew.
//!
//! A right is named as the project's file writes it, and where it is held
//! after a colon: `full`, `diagnostics`, `lock:sites=berlin,hamburg`,
//! `rollout:machines=gw,nas`.
//!
//! [decision 0096]: ../../../../docs/decisions/0096-the-administrators-rights.md

use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_config::schema::administrators::change::{self, Admission, Change};
use atomos_output::{Output, Summary};
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
use atomos_vault::administrator::{Appointment, PublicKey};

use super::departure::{self, Derives};
use super::{Recipient, Undoing, acting, read, recipients, same_recipients, together_with};
use crate::vault::{self, Performance};

/// What an appointment that fails says.
const APPOINTING: Undoing = Undoing {
    nothing: "nobody was appointed anew",
    again: "put the project's file and its vault back from the repository, and run it again",
};

/// The grant `spec` names: a right of the catalogue, alone for every machine
/// of the project, or with `:machines=` or `:sites=` and the names it is held
/// on, joined by commas.
///
/// # Errors
///
/// A right the catalogue lacks, a scope of another kind, or one naming
/// nothing.
pub(crate) fn granted(spec: &str) -> Result<Grant, Error> {
    let (word, scope) = spec.split_once(':').unwrap_or((spec, ""));
    let right = Right::read(word).with_context(|| {
        format!(
            "--right {spec:?} names no right of atomos's catalogue: {} (decision 0096)",
            Right::ALL.map(Right::word).join(", ")
        )
    })?;
    if scope.is_empty() {
        return Ok(Grant {
            right,
            scope: Scope::Project,
        });
    }
    let (kind, names) = scope.split_once('=').unwrap_or((scope, ""));
    let names = names
        .split(',')
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    let scope = match (kind, scope.contains('=')) {
        ("machines", true) => Scope::Machines(names),
        ("sites", true) => Scope::Sites(names),
        _ => anyhow::bail!(
            "--right {spec:?} is held on {kind:?}: a right is held on `machines=` or `sites=` and \
             their names, or on every machine with neither"
        ),
    };
    Ok(Grant { right, scope })
}

/// The grants `specs` name, as the catalogue takes them.
///
/// # Errors
///
/// None given, one that names nothing, or grants the catalogue refuses.
pub(crate) fn grants(specs: &[String]) -> Result<Grants, Error> {
    anyhow::ensure!(
        !specs.is_empty(),
        "an administrator holds a right or more: name each with --right -- `--right full` for \
         an owner, `--right diagnostics` or `--right lock:sites=berlin` for less (decision 0096)"
    );
    let grants = specs
        .iter()
        .map(|spec| granted(spec))
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(Grants::new(grants)?)
}

/// What `atomos admin list` says of `appointment`: each right and where it
/// is held, and whether they are external.
pub(crate) fn said(appointment: &Appointment) -> String {
    let rights: Vec<String> = appointment
        .rights
        .iter()
        .map(|grant| match &grant.scope {
            Scope::Project => grant.right.to_string(),
            Scope::Machines(names) | Scope::Sites(names) => {
                let names: Vec<&str> = names.iter().map(String::as_str).collect();
                format!("{} on {}", grant.right, names.join(", "))
            }
        })
        .collect();
    format!(
        "{}{}",
        rights.join("; "),
        if appointment.external {
            ", external"
        } else {
            ""
        }
    )
}

/// `atomos admin set <name>`: the administrator `name` appointed anew by
/// an owner at the keyboard -- the rights `specs` in place of theirs, and
/// external or staff where `external` says, as they were otherwise -- their
/// admission signed again over it. The vault follows `full`: encrypted to
/// their key as well where they gain it, and anew, to a new key for those
/// who keep it, where they lose it, every secret they could read said to be
/// changed -- and its anchor keeps the appointment as it is now. Rehearsed
/// (`performance`), every check made by the public half of the key at the
/// keyboard, what would change said, and nothing written, signed or asked.
///
/// # Errors
///
/// An acting administrator who holds no `full` or whose key has expired,
/// nobody of that name or one who asks, grants the catalogue refuses, a
/// file that would not read, or one that cannot be written.
pub(crate) fn rights(
    project: &Path,
    name: &str,
    (specs, external): (&[String], Option<bool>),
    performance: &Performance,
    output: &Output,
) -> Result<(), Error> {
    let display = project.display().to_string();
    let before = read(project)?;
    let (entry, was, appointment) = anew(&before, &display, name, (specs, external))?;
    let record = atomos_config::schema::administrators::read(&display, entry)?;
    let first = atomos_config::schema::administrators::renewed(&display, entry)?
        .into_iter()
        .next()
        .unwrap_or_else(|| record.clone());
    let vaulted = match (was.rights.is_full(), appointment.rights.is_full()) {
        (false, true) => Some(Vault::Gained),
        (true, false) => {
            losing_full(&before, name)?;
            Some(Vault::Lost)
        }
        _ => None,
    };
    // A register that takes no act now refuses the scope before anything
    // is asked, in a rehearsal too (D-20261225-0413-3).
    crate::register::writable(project, output)?;
    performance.ready(&vault::opening_asks(project))?;
    let asking = match performance {
        Performance::Rehearsed { .. } => {
            return rehearsed(project, name, (&was, &appointment), vaulted, output);
        }
        Performance::Performed(asking) => asking,
    };
    let (leaver, derives) = losing_said(project, (name, &record.key), vaulted, output)?;
    vault::asked_for_opening(project, asking)?;
    let own = vault::administrator_key(asking)?;
    let owner = acting(project, &own)?;
    // The vault's lock taken first: the register's checkpoint seed, where it
    // is made, is written through it too.
    let mut guard = vault::Guard::taken(project)?;
    // The register's scope judged, and kept pending, before anything is
    // written: one it refuses appoints nobody anew.
    let logging = crate::register::listing(
        &mut guard,
        &own,
        &crate::register::Change::Scope(&record.key, &appointment.rights),
        output,
    )?;
    let signature = first.admitted_by(&own, &appointment)?.to_string();
    let original = crate::reading::hand_written(project)?;
    let changed = change::changed(
        &original,
        &[Change::Admitted {
            name,
            admission: Admission {
                by: &owner.name,
                signature: &signature,
                appointment: Some(&appointment),
            },
        }],
    )?;
    let path = guard.path();
    let mut summary = Summary::new("Administrator appointed anew");
    summary.row(["Name", name]);
    summary.row(["Was", &said(&was)]);
    summary.row(["Is", &said(&appointment)]);
    summary.row(["Signed by", &owner.name]);
    let opened = guard.opened_with(&own)?;
    let listed = recipients(project, &before)?;
    same_recipients(project, &opened, &listed)?;
    let anchor = vault::anchor_for(project, &changed)?;
    let (mut written, departed) = appointed(
        (project, opened),
        (vaulted, &record.key, &listed),
        (&leaver, path, &derives),
        &mut summary,
    )?;
    // Its anchor with the appointment as it is now, so that the one of
    // before put back differs from it.
    written.anchored(&anchor)?;
    crate::register::pended(logging.as_ref())?;
    together_with(
        project,
        (&original, changed),
        (&guard, &written),
        departed,
        APPOINTING,
    )?;
    crate::register::listed(project, logging, output)?;
    output.summary(&summary);
    Ok(())
}

/// The project's vault `opened`, at `path`, as an appointment anew of the
/// administrator `leaver`, whose key is `key`, leaves it -- as `vaulted`
/// says: encrypted to the same owners still; to their key as well where
/// they gain `full`; or anew, to a new key for those of `listed` who keep
/// it, where they lose it, and their departure made in it as `derives`
/// reads the project whose file is `project`, said in `summary`. The vault,
/// and the public files the departure made anew.
///
/// # Errors
///
/// A vault that cannot be encrypted to their key, or anew, or a departure
/// that cannot be made.
fn appointed(
    (project, opened): (&Path, atomos_vault::project::Vault),
    (vaulted, key, listed): (Option<Vault>, &PublicKey, &[Recipient]),
    (leaver, path, derives): (&atomos_vault::departure::Leaver, &Path, &Derives),
    summary: &mut Summary,
) -> Result<
    (
        atomos_vault::project::Vault,
        Vec<atomos_yaml_edit::Replacement>,
    ),
    Error,
> {
    Ok(match vaulted {
        None => (opened, Vec::new()),
        Some(Vault::Gained) => {
            let mut opened = opened;
            opened.admit(key)?;
            summary.row([
                "Vault",
                &format!("{}, encrypted to their key as well", path.display()),
            ]);
            (opened, Vec::new())
        }
        Some(Vault::Lost) => {
            let mut rekeyed = opened.rekeyed(&without(listed, key))?;
            let departed =
                departure::departed(project, &mut rekeyed, std::slice::from_ref(leaver), derives)?;
            summary.row([
                "Vault",
                &format!(
                    "{}, encrypted anew without them: they could read every entry, and a copy \
                     they kept opens with their key still",
                    path.display()
                ),
            ]);
            departure::said(
                summary,
                &departed.plan,
                derives,
                std::slice::from_ref(leaver),
            );
            (rekeyed, departed.files)
        }
    })
}

/// The administrator `name` of `before`, the project file read as
/// `display`, appointed anew to the rights `specs` and, where it says,
/// `external`: their entry, their appointment as it is, and the new one.
///
/// # Errors
///
/// Nobody of that name or one who asks, grants the catalogue refuses, a
/// record that does not read, or an appointment that changes nothing.
fn anew<'a>(
    before: &'a atomos_config::project::Project,
    display: &str,
    name: &str,
    (specs, external): (&[String], Option<bool>),
) -> Result<
    (
        &'a atomos_config::schema::administrators::Administrator,
        Appointment,
        Appointment,
    ),
    Error,
> {
    let entry = before
        .administrators
        .iter()
        .find(|entry| entry.name.value == name)
        .with_context(|| format!("{display} lists nobody called {name:?}"))?;
    anyhow::ensure!(
        entry.admitted.is_some(),
        "{name} asks to be admitted, and holds no right yet: `atomos admin add {name} --right …` \
         admits them"
    );
    let was = before.appointment(display, entry)?;
    let appointment = Appointment {
        rights: grants(specs)?,
        external: external.unwrap_or(was.external),
        ..was.clone()
    };
    anyhow::ensure!(
        appointment != was,
        "{name} is appointed so already: nothing was changed"
    );
    Ok((entry, was, appointment))
}

/// `name`, whose key is `key`, as one who leaves the vault of `project`,
/// and the project as a departure reads it: where they lose it, as
/// `vaulted` says, their departure said before the passphrase that
/// confirms it.
///
/// # Errors
///
/// A vault that does not read.
fn losing_said(
    project: &Path,
    (name, key): (&str, &PublicKey),
    vaulted: Option<Vault>,
    output: &Output,
) -> Result<(atomos_vault::departure::Leaver, Derives), Error> {
    let derives = Derives::of(project);
    let leaver = atomos_vault::departure::Leaver {
        fingerprint: key.fingerprint(),
        name: name.to_owned(),
    };
    if matches!(vaulted, Some(Vault::Lost)) {
        let path = vault::existing(project)?;
        departure::preview(&path, std::slice::from_ref(&leaver), &derives, output)?;
    }
    Ok((leaver, derives))
}

/// Whether `name` may lose `full` in the project `read`: not where an
/// admission of the list stands on it -- theirs of themselves as its first,
/// or another's they made -- which would admit nobody any more.
///
/// # Errors
///
/// Every administrator they admitted, themselves included, said.
fn losing_full(read: &atomos_config::project::Project, name: &str) -> Result<(), Error> {
    let admitted: Vec<&str> = read
        .administrators
        .iter()
        .filter(|other| {
            other
                .admitted
                .as_ref()
                .is_some_and(|admission| admission.by.value == name)
        })
        .map(|other| other.name.value.as_str())
        .collect();
    anyhow::ensure!(
        admitted.is_empty(),
        "{name} admitted {}, and an admission stands on its admitter's `full`: `atomos admin \
         remove {name}` admits them again by you, and `atomos admin add {name} --right …` \
         admits {name} anew with what they keep (decision 0096)",
        admitted
            .iter()
            .map(|other| if *other == name { "themselves" } else { other })
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

/// [`rights`] rehearsed, once every check of it is made: the vault the
/// appointment is kept beside, which the run opens, there; the owner at the
/// keyboard by their key's public half; and what would change said --
/// `name`'s appointment `was` and `is`, and what becomes of the vault.
///
/// # Errors
///
/// No vault, or a key at the keyboard that is no owner's of the project.
fn rehearsed(
    project: &Path,
    name: &str,
    (was, is): (&Appointment, &Appointment),
    vaulted: Option<Vault>,
    output: &Output,
) -> Result<(), Error> {
    let path = vault::existing(project)?;
    let owner = super::acting_rehearsed(project)?;
    let mut summary = Summary::new("Administrator would be appointed anew");
    summary.row(["Name", name]);
    summary.row(["Was", &said(was)]);
    summary.row(["Is", &said(is)]);
    summary.row(["Would be signed by", &super::signer(&owner)]);
    summary.row([
        "Vault",
        &match vaulted {
            None => format!("{}, as it is", path.display()),
            Some(Vault::Gained) => format!("{}, encrypted to their key as well", path.display()),
            Some(Vault::Lost) => format!(
                "{}, encrypted anew without them, and every secret they could read said, to be \
                 changed",
                path.display()
            ),
        },
    ]);
    summary.row([
        "Asked when it runs",
        "the passphrase of your administrator key, which signs the appointment and opens the \
         vault",
    ]);
    output.summary(&summary);
    Ok(())
}

/// What an appointment anew does to the vault: its key wrapped to theirs
/// as well, or the vault encrypted anew without them.
#[derive(Clone, Copy)]
enum Vault {
    /// They hold `full` now, and did not.
    Gained,
    /// They held `full`, and do not now.
    Lost,
}

/// The keys of `listed`, but `leaving`.
fn without(listed: &[Recipient], leaving: &PublicKey) -> Vec<PublicKey> {
    listed
        .iter()
        .filter(|each| &each.key != leaving)
        .map(|each| each.key.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::Appointment;
    use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};

    use super::{granted, grants, said};

    #[test]
    fn a_right_is_named_with_where_it_is_held_after_a_colon() {
        assert_eq!(
            granted("full").expect("a right"),
            Grant {
                right: Right::Full,
                scope: Scope::Project
            }
        );
        assert_eq!(
            granted("lock:sites=berlin,hamburg").expect("a right"),
            Grant {
                right: Right::Lock,
                scope: Scope::Sites(["berlin".to_owned(), "hamburg".to_owned()].into())
            }
        );
        assert_eq!(
            granted("rollout:machines=gw").expect("a right").scope,
            Scope::Machines(["gw".to_owned()].into())
        );
        let said = |spec: &str| granted(spec).expect_err("refused").to_string();
        assert!(
            said("owner").contains("names no right"),
            "{}",
            said("owner")
        );
        assert!(said("lock:racks=a").contains("held on \"racks\""));
        assert!(said("lock:sites").contains("held on \"sites\""));
        // Named nowhere: the catalogue says so.
        let nowhere = grants(&["lock:sites=".to_owned()])
            .expect_err("refused")
            .to_string();
        assert!(nowhere.contains("empty list"), "{nowhere}");
        let none = grants(&[]).expect_err("refused").to_string();
        assert!(none.contains("--right full"), "{none}");
        let twice = grants(&["lock".to_owned(), "lock:sites=a".to_owned()])
            .expect_err("refused")
            .to_string();
        assert!(twice.contains("twice"), "{twice}");
    }

    /// Verifies: decision 0096. Technique: example. Oracle: specification.
    /// Specification-based: an appointment is said in one line, each right
    /// with where it is held, in the catalogue's order, and an external
    /// said so. Oracle: decision 0096's catalogue and `atomos admin list`'s
    /// reference.
    #[test]
    fn an_appointment_is_said_in_a_line() {
        let appointment = Appointment {
            mail: "anna@example.org".to_owned(),
            external: true,
            rights: grants(&[
                "lock:sites=hamburg,berlin".to_owned(),
                "diagnostics".to_owned(),
                "rollout:machines=gw".to_owned(),
            ])
            .expect("grants"),
        };
        assert_eq!(
            said(&appointment),
            "rollout on gw; diagnostics; lock on berlin, hamburg, external"
        );
        let owner = Appointment {
            mail: "nick@example.org".to_owned(),
            external: false,
            rights: Grants::full(),
        };
        assert_eq!(said(&owner), "full");
    }
}
