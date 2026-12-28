// SPDX-License-Identifier: Apache-2.0

//! The unit's realiser (decision 0275 points 1 to 3; roadmap M3.142): a
//! unit's file beside the units written for the machine,
//! `/etc/systemd/system/<unit>`, `0644`, `root`'s, its text the one writer's
//! ([`crate::unit_text`]). Its sections are the ones its type reads --
//! `[Unit]`, the type's own and `[Install]` -- and its directives the ones
//! the shipped systemd reads there; a scope, which its manager makes at run
//! time, has no file to write, and an instance of a template is written as
//! its template: the machine's units are written by their own names, which
//! an instance's enablement and drop-ins read (`own`), so that what one
//! instance needs of its own is a drop-in over it (the coordinator's ruling
//! of 2026-12-28 on the review of unitresources2, finding 3).

use atomos_objects::UnitType;

use crate::realise::{Patch, Refusal, View};
use crate::resource::Unit;
use crate::units::{FIRST, INSTALL, file, ignored, known, read, said, unit_text};

/// The entry `unit` adds to the tree: its file.
///
/// # Errors
///
/// [`Refusal::Unmet`] for a scope, an instance of a template, a section its
/// type does not read, a directive the shipped systemd does not read in its
/// section, and an identifier the composition does not have.
pub(crate) fn realise(unit: &Unit, view: &mut dyn View) -> Result<Patch, Refusal> {
    let kind = unit.name.kind();
    if kind == UnitType::Scope {
        return Err(Refusal::Unmet(format!(
            "{}: a scope is made by its manager at run time and has no unit file \
             (systemd.scope(5))",
            unit.name
        )));
    }
    let template = unit.name.file();
    if template != unit.name {
        return Err(Refusal::Unmet(format!(
            "{}: an instance is made from its template's file, {template}, which the machine \
             writes; what this instance needs of its own is a drop-in over it",
            unit.name
        )));
    }
    read(&unit.sections, |section| {
        section == FIRST || section == INSTALL || kind.section() == Some(section)
    })
    .map_err(|section| ignored(&unit.name.to_string(), section))?;
    known(&unit.sections).map_err(|why| said(&unit.name.to_string(), &why))?;
    let text = unit_text(&unit.sections, view).map_err(|why| said(&unit.name.to_string(), &why))?;
    Patch::new().with(unit.path(), file(text))
}
