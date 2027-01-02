// SPDX-License-Identifier: GPL-3.0-or-later

//! The units the Console and its host service hold each other to, as the
//! desktop's rulebook asks of a privileged D-Bus method's caller (R22.35):
//! the unit a process runs in -- the service by the control group of the
//! process a descriptor names (`atomos-peer`, decision 0216), the Console
//! by the person's service manager's answer for it (`GetUnitByPIDFD`) --,
//! not transient, its unit file and every drop-in under `/usr`, as
//! `atomos_systemd_client::unit::Unit::installed` judges it, the one
//! judgement of that (decision 0274 remembers a person's grant to an app
//! by it).
//!
//! Both directions are checked. The service starts a shell only for the
//! Console's own unit as the image installed it ([`console`]): the app's
//! claim to its unit by the unit's name (`atomos_peer::unit::Placement::
//! claim`) turned into the proof by the manager's description
//! ([`Unit::granted`], [`InstalledApp`]) -- the first grant of an app by
//! that proof --; the Console hands the
//! keys a person types only to the process that owns the service's name
//! and runs in the service's own unit ([`host`]) -- a name alone is no
//! identity: the service ends when idle, and whatever takes its name then
//! would be handed every password typed into a terminal.
//!
//! A unit is as the person's service manager describes it, read by the one
//! client of systemd's manager ([`Unit`]), and judged installed by that
//! client's one judgement, which says what the description is worth and
//! when it is asked ([`Unit::installed`]), and which manager's unit it is:
//! both are units of the person's own manager ([`Manager::User`]).

use atomos_peer::unit::Placement;
use atomos_systemd_client::unit::{
    Installed, InstalledApp, Manager, NotGranted, NotInstalled, Unit,
};

/// The host service's unit, which the image installs.
pub const HOST: &str = "atomos-console-host.service";

/// The Console's app ID: its desktop file ID without `.desktop` (decision
/// 0239), by which its own unit is named -- by the one function every
/// app's unit is named by, `atomos_app_id::app_unit` --, and the app
/// whose claim [`console`] grants.
pub const CONSOLE_ID: &str = atomos_namespace::reverse_domain!("Console");

atomos_error::error! {
    /// Why a unit is not the one asked for.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// It is another unit.
        #[error("the unit {found:?} is not {expected}")]
        Other {
            /// The unit found.
            found: String,
            /// What was asked for.
            expected: &'static str,
        },
        /// It is transient, or read from a file the image did not install, as
        /// the one judgement of that says ([`Unit::installed`]).
        #[error("the unit is not the one the image installed")]
        NotInstalled(#[from] NotInstalled),
        /// It is installed as the system manager's unit, not the person's own.
        #[error("the unit {unit} is installed as the {manager} manager's, not the person's own")]
        Manager {
            /// The unit.
            unit: String,
            /// The manager its file's directory says.
            manager: Manager,
        },
        /// It is named as an app's and is no app's own unit there: a scope, an
        /// instance or a launcher's unit bearing an app's name
        /// (`atomos_peer::unit::Placement::claim`).
        #[error("the unit is no app's own")]
        Unclaimed(#[from] atomos_peer::unit::Error),
        /// The Console's claim to its unit, which the manager's description
        /// does not bear out ([`Unit::granted`]).
        #[error(transparent)]
        NotGranted(#[from] NotGranted),
    }
}

/// The Console in its own unit as the image installed it, where
/// `placement`, where the caller's process runs, is the Console's own unit
/// by its name -- `app-<CONSOLE_ID>.service` directly in the apps' slice,
/// the one the image installs and the session bus starts the Console by
/// (decision 0239) -- and `unit`, the manager's description of that unit,
/// bears the claim out ([`Unit::granted`]): the one proof of an app,
/// [`InstalledApp`], never the name alone.
///
/// # Errors
///
/// [`Refusal::Unclaimed`] for a unit bearing an app's name that is not its
/// own, [`Refusal::Other`] for the host or another app, and
/// [`Refusal::NotGranted`] where the description refuses the claim.
pub fn console(placement: &Placement, unit: &Unit) -> Result<InstalledApp, Refusal> {
    let claim = placement
        .claim()?
        .filter(|claim| claim.app().as_str() == CONSOLE_ID)
        .ok_or_else(|| Refusal::Other {
            found: placement.unit.clone(),
            expected: "the Console's app unit",
        })?;
    Ok(unit.granted(&claim)?)
}

/// Whether `unit` is the host service's unit, as the image installed it
/// for the person's own manager.
///
/// # Errors
///
/// [`Refusal`] where it is another unit, not the image's, or the system
/// manager's.
pub fn host(unit: &Unit) -> Result<Installed, Refusal> {
    if unit.id != HOST {
        return Err(Refusal::Other {
            found: unit.id.clone(),
            expected: "the Console's host service",
        });
    }
    let installed = unit.installed()?;
    match installed.manager() {
        Manager::User => Ok(installed),
        manager @ Manager::System => Err(Refusal::Manager {
            unit: unit.id.clone(),
            manager,
        }),
    }
}
