// SPDX-License-Identifier: GPL-3.0-or-later

//! The units the Console and its host service hold each other to, as the
//! desktop's rulebook asks of a privileged D-Bus method's caller (R22.35):
//! the unit a process runs in -- the service by the control group of the
//! process a descriptor names (`atomos-peer`, decision 0216), the Console
//! by the person's service manager's answer for it (`GetUnitByPIDFD`) --,
//! not transient, its unit file and every drop-in under `/usr`.
//!
//! Both directions are checked. The service starts a shell only for an
//! instance of the Console's app unit ([`console`]); the Console hands the
//! keys a person types only to the process that owns the service's name
//! and runs in the service's own unit ([`host`]) -- a name alone is no
//! identity: the service ends when idle, and whatever takes its name then
//! would be handed every password typed into a terminal.
//!
//! Only root writes under `/usr`; the person writes their own unit files
//! and drop-ins (`~/.config/systemd/user`, `$XDG_RUNTIME_DIR/systemd`),
//! and a drop-in there could set another `ExecStart=` on the image's unit.

/// The host service's unit, which the image installs.
pub const HOST: &str = "atomos-console-host.service";

/// The template whose instances are the Console's app units, as the
/// atomos sandbox starts every app (roadmap M22.3: `app-atomos-<id>@`),
/// named up to and with its `@`.
pub const CONSOLE_INSTANCES: &str = "app-atomos-de.ts13.atomos.Console@";

/// Where a unit's file and its drop-ins must be: the image's, which only
/// root writes.
pub const UNIT_FILES: &str = "/usr/";

/// A unit as the person's service manager describes it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Unit {
    /// Its name (`Id`).
    pub id: String,
    /// Whether it was made at run time rather than read from a file
    /// (`Transient`).
    pub transient: bool,
    /// The file it was read from (`FragmentPath`): its template's, for an
    /// instance.
    pub fragment: String,
    /// The drop-ins that change it (`DropInPaths`).
    pub drop_ins: Vec<String>,
}

/// Why a unit is not the one asked for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// It is another unit.
    #[error("the unit {found:?} is not {expected}")]
    Other {
        /// The unit found.
        found: String,
        /// What was asked for.
        expected: &'static str,
    },
    /// It is transient, or read from a file the image did not install.
    #[error("the unit {0:?} is not the one the image installed")]
    NotInstalled(String),
}

/// Whether `unit` is an instance of the Console's app unit, as the image
/// installed it.
///
/// # Errors
///
/// [`Refusal`] where it is another unit, or not the image's.
pub fn console(unit: &Unit) -> Result<(), Refusal> {
    let instance = unit
        .id
        .strip_prefix(CONSOLE_INSTANCES)
        .and_then(|rest| rest.strip_suffix(".service"))
        .is_some_and(|instance| !instance.is_empty());
    if !instance {
        return Err(Refusal::Other {
            found: unit.id.clone(),
            expected: "an instance of the Console's app unit",
        });
    }
    installed(unit)
}

/// Whether `unit` is the host service's unit, as the image installed it.
///
/// # Errors
///
/// [`Refusal`] where it is another unit, or not the image's.
pub fn host(unit: &Unit) -> Result<(), Refusal> {
    if unit.id != HOST {
        return Err(Refusal::Other {
            found: unit.id.clone(),
            expected: "the Console's host service",
        });
    }
    installed(unit)
}

/// Whether `unit` is not transient, and its file and every drop-in are the
/// image's.
fn installed(unit: &Unit) -> Result<(), Refusal> {
    let image = !unit.transient
        && the_image_s(&unit.fragment)
        && unit.drop_ins.iter().all(|drop_in| the_image_s(drop_in));
    if image {
        Ok(())
    } else {
        Err(Refusal::NotInstalled(unit.id.clone()))
    }
}

/// Whether `path` is under [`UNIT_FILES`], with no part that climbs or
/// stays.
fn the_image_s(path: &str) -> bool {
    path.strip_prefix(UNIT_FILES).is_some_and(|rest| {
        rest.split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
    })
}
