// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The units the Console and its host service hold each other to, as the
//! desktop's rulebook asks of a privileged D-Bus method's caller (R22.35):
//! the unit a process runs in -- the service by the control group of the
//! process a descriptor names (`atomos-peer`, decision 0216), the Console
//! by the person's service manager's answer for it (`GetUnitByPIDFD`) --,
//! not transient, its unit file and every drop-in under `/usr`, as
//! `atomos_systemd_client::unit::Unit::installed` judges it, the one judgement of
//! that (decision 0274 holds a person's grant to an app's unit by it).
//!
//! Both directions are checked. The service starts a shell only for the
//! Console's own unit ([`console`]); the Console hands the
//! keys a person types only to the process that owns the service's name
//! and runs in the service's own unit ([`host`]) -- a name alone is no
//! identity: the service ends when idle, and whatever takes its name then
//! would be handed every password typed into a terminal.
//!
//! A unit is as the person's service manager describes it, read by the one
//! client of systemd's manager ([`Unit`]).
//!
//! Only root writes under `/usr`; the person writes their own unit files
//! and drop-ins (`~/.config/systemd/user`, `$XDG_RUNTIME_DIR/systemd`),
//! and a drop-in there could set another `ExecStart=` on the image's unit.

use atomos_systemd_client::unit::Unit;

/// The host service's unit, which the image installs.
pub const HOST: &str = "atomos-console-host.service";

/// The Console's app ID: its desktop file ID without `.desktop` (decision
/// 0239), by which its own unit is named -- by the one function every
/// app's unit is named by, `atomos_peer::unit::app_unit`, which the host
/// service hands [`console`] its name from.
pub const CONSOLE_ID: &str = atomos_namespace::reverse_domain!("Console");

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

/// Whether `unit` is the Console's own unit, named `own`, which the image
/// installs and the session bus starts the Console by, as it starts every
/// app for a launcher (decision 0239) -- `app-<CONSOLE_ID>.service`, as the
/// host service names it by [`CONSOLE_ID`] --, as the image installed it.
///
/// # Errors
///
/// [`Refusal`] where it is another unit, or not the image's.
pub fn console(unit: &Unit, own: &str) -> Result<(), Refusal> {
    if unit.id != own {
        return Err(Refusal::Other {
            found: unit.id.clone(),
            expected: "the Console's app unit",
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

/// Whether `unit` is as the image installed it, by the one judgement
/// of that ([`Unit::installed`]).
fn installed(unit: &Unit) -> Result<(), Refusal> {
    if unit.installed() {
        Ok(())
    } else {
        Err(Refusal::NotInstalled(unit.id.clone()))
    }
}
