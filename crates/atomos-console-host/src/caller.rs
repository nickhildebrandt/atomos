// SPDX-License-Identifier: GPL-3.0-or-later

//! Who calls: the process behind a caller's connection, identified as the
//! desktop's rulebook asks of every privileged method (R22.35) -- by a
//! descriptor of the process, and the unit the person's service manager
//! places that process in, not transient, its unit file and drop-ins under
//! `/usr` ([`atomos_console_model::unit::console`]) -- never by a bus name
//! or a process number alone.
//!
//! The bus hands the descriptor: `GetConnectionCredentials`' `ProcessFD`
//! ([`Connection::credentials`]), a pidfd the bus took when the caller
//! connected (dbus-daemon 1.15.6, dbus-broker and atomos's own broker). A
//! bus that does not is refused: a process number read from it could name
//! another process by the time it is used.
//!
//! The unit is the one whose control group holds the process the
//! descriptor names, as `atomos-peer` reads it for every service (decision
//! 0216, [`atomos_peer::unit::placed`]): the process's group in the
//! person's service manager, read by the descriptor and the process still
//! there after. A group the caller made below its own unit's, under any
//! name -- one named like the Console's app unit among them -- is its
//! unit's still. The manager then says where it runs that unit
//! (`ControlGroup`), which must be the group the caller's names -- a group
//! of the unit's name the caller made elsewhere in the person's tree is
//! refused --, and describes it by its name ([`manager::unit`],
//! [`atomos_systemd_client::unit::described`]): whether it is transient,
//! its file and its drop-ins, which only the manager knows.
//!
//! The manager asked is the person's as PID 1 names it, anchored anew for
//! every caller ([`manager::anchored`], attack-r19-1, 2026-12-30): the
//! connection holding systemd's name on the session bus whose process is
//! the main process of `user@<uid>.service`, asked by its unique name. A
//! program of the person's that took systemd's name answers nothing here:
//! the caller is refused with the anchoring's word ([`Refusal::word`]), and
//! nothing is started.

use std::path::Path;

use atomos_console_model::unit;
use atomos_dbus::connection::{self, Connection, Credentials};
use atomos_dbus::message::Message;
use atomos_systemd_client::anchor::{self, UserInstance};
use atomos_systemd_client::manager::Instance;
use atomos_systemd_client::service;
use atomos_systemd_client::unit::Unit;

use crate::manager;

/// A caller, identified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The unit its process runs in.
    pub unit: Unit,
    /// The person's manager, anchored as the caller was identified: the
    /// one asked for what the call needs.
    pub manager: UserInstance,
}

/// Why a caller is refused.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// The message names no sender.
    #[error("the call names no sender")]
    NoSender,
    /// The bus did not say who the sender is: it refused, or handed no
    /// descriptor of the caller's process.
    #[error("the bus could not say who called")]
    Bus(#[from] connection::Error),
    /// The caller runs as another user.
    #[error("the caller runs as user {0}, not as this service's")]
    OtherUser(u32),
    /// The caller's unit is not the Console's, as the image installed it.
    #[error("the caller may not start a shell")]
    Unit(#[from] unit::Refusal),
    /// The caller's process could not be placed: its group does not read,
    /// or it ended while it was read.
    #[error("the caller's unit could not be told")]
    Unplaced(#[from] atomos_peer::Refusal),
    /// The caller's process runs in no unit of the person's manager.
    #[error("the caller runs in no unit of the person's service manager")]
    Outside,
    /// The person's service manager was not anchored: nobody holds
    /// systemd's name, or a program PID 1 does not name as hers.
    #[error("the person's service manager was not anchored")]
    Unanchored(#[from] anchor::Refusal),
    /// The service manager could not say what the caller's unit is.
    #[error("the service manager could not say what the caller's unit is")]
    Manager(#[from] manager::Error),
    /// The service manager has no unit loaded of the name the caller's
    /// group has.
    #[error("the service manager has no unit {0:?} loaded")]
    Unloaded(String),
    /// The manager runs the unit the caller's group is named as in another
    /// group: the caller made a group of that name elsewhere in the
    /// person's tree.
    #[error("the service manager runs {unit} elsewhere than the caller's group")]
    Elsewhere {
        /// The unit's name.
        unit: String,
    },
    /// The caller's process ended while it was identified: what holds its
    /// connection now was never placed in a unit.
    #[error("the caller ended while it was identified")]
    Ended,
}

impl Refusal {
    /// The word of a refusal for a manager that was not anchored, the
    /// anchoring's own ([`anchor::Refusal::word`]); none for any other.
    #[must_use]
    pub const fn word(&self) -> Option<&'static str> {
        match self {
            Self::Unanchored(refusal) => Some(refusal.word()),
            _ => None,
        }
    }
}

/// The caller of `call` on `connection`, the session bus, identified, where
/// it is the Console: its process's group read under `processes` (`/proc`
/// on a machine), its unit asked of the person's manager as anchored by
/// `system`, the system bus.
///
/// # Errors
///
/// [`Refusal`] where it cannot be identified or is not the Console, or the
/// manager was not anchored.
pub fn identify(
    (connection, system): (&mut Connection, &mut Connection),
    call: &Message,
    processes: &Path,
) -> Result<Caller, Refusal> {
    let sender = call.sender().ok_or(Refusal::NoSender)?.to_string();
    let Credentials { uid: user, process } = connection.credentials(&sender, manager::PATIENCE)?;
    same_user(user, atomos_syscall::process::getuid().as_raw())?;
    let placed = atomos_peer::unit::placed(&process, user, processes)?.ok_or(Refusal::Outside)?;
    let manager = manager::anchored(connection, system)?;
    let object = manager::unit(connection, &manager, &placed.unit)?
        .ok_or_else(|| Refusal::Unloaded(placed.unit.clone()))?;
    // The manager's own word on where it runs that unit: the caller's group
    // is that unit's -- the manager's slices and the unit -- never a group
    // of the same name the caller made elsewhere in the person's tree.
    let group = manager::property(connection, &manager, &object, &service::CONTROL_GROUP)?;
    if group != in_the_manager(user, &placed) {
        return Err(Refusal::Elsewhere { unit: placed.unit });
    }
    let unit = atomos_systemd_client::unit::described(Instance::User(&manager), &object)
        .and_then(|call| call.on(connection, manager::PATIENCE))
        .map_err(manager::Error::from)?;
    unit::console(&unit, &atomos_peer::unit::app_unit(unit::CONSOLE_ID))?;
    // R22.35: the process placed is still there after the check.
    if atomos_syscall::process::pidfd_ended(&process) != Ok(false) {
        return Err(Refusal::Ended);
    }
    Ok(Caller { unit, manager })
}

/// The group of user `user`'s manager that `placed` names: the manager's
/// own, then the slices, then the unit -- as systemd names a unit's group
/// from the hierarchy's root (`ControlGroup`).
fn in_the_manager(user: u32, placed: &atomos_peer::unit::Placement) -> String {
    let mut path = format!("/user.slice/user-{user}.slice/user@{user}.service");
    for component in placed.slices.iter().chain([&placed.unit]) {
        path.push('/');
        path.push_str(component);
    }
    path
}

/// Whether `user`, the caller's, is `own`, the service's.
fn same_user(user: u32, own: u32) -> Result<(), Refusal> {
    (user == own).then_some(()).ok_or(Refusal::OtherUser(user))
}

#[cfg(test)]
mod tests {
    use super::same_user;

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// the rulebook's R22.35: only the service's own user starts a shell.
    #[test]
    fn a_caller_of_another_user_is_refused() {
        assert!(same_user(1000, 1000).is_ok());
        let other = same_user(0, 1000).expect_err("another user");
        assert_eq!(
            other.to_string(),
            "the caller runs as user 0, not as this service's"
        );
    }
}
