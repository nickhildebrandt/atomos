// SPDX-License-Identifier: GPL-3.0-or-later

//! Who calls: the process behind a caller's connection, identified as the
//! desktop's rulebook asks of every privileged method (R22.35) -- by a
//! descriptor of the process, and the unit the person's service manager
//! places that process in, not transient, its unit file and drop-ins under
//! `/usr` ([`atomos_console_model::unit::console`]) -- never by a bus name
//! or a process number alone.
//!
//! The bus hands the descriptor: `GetConnectionCredentials`' `ProcessFD`,
//! a pidfd the bus took when the caller connected (dbus-daemon 1.15.6 and
//! dbus-broker; the atomos broker, M22.37, will hand it too). A bus that
//! does not is refused: a process number read from it could name another
//! process by the time it is used.
//!
//! The unit is the one whose control group holds the process the
//! descriptor names, as `atomos-peer` reads it for every service (decision
//! 0216, [`atomos_peer::unit::whereabouts`]): the process's group in the
//! person's service manager, read by the descriptor and the process still
//! there after. A group the caller made below its own unit's, under any
//! name -- one named like the Console's app unit among them -- is its
//! unit's still. The manager then says where it runs that unit
//! (`ControlGroup`), which must be the group the caller's names -- a group
//! of the unit's name the caller made elsewhere in the person's tree is
//! refused --, and describes it by its name ([`manager::unit`],
//! [`atomos_systemd_client::unit::described`]): whether it is transient,
//! its file and its drop-ins, which only the manager knows.

use std::path::Path;

use atomos_console_model::unit;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_peer::unit::Whereabouts;
use atomos_systemd_client::service;
use atomos_systemd_client::unit::Unit;

use crate::manager;

/// A caller, identified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The unit its process runs in.
    pub unit: Unit,
}

/// Why a caller is refused.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// The message names no sender.
    #[error("the call names no sender")]
    NoSender,
    /// The bus could not be asked who the sender is.
    #[error("the bus could not say who called")]
    Bus(#[from] connection::Error),
    /// The caller's unit is not the Console's, as the image installed it.
    #[error("the caller may not start a shell")]
    Unit(#[from] unit::Refusal),
    /// The caller is not identified as the person's: it runs as another
    /// user, or its group does not read, or it ended while it was read.
    #[error("the caller could not be told")]
    Unidentified(#[from] atomos_peer::unit::Unidentified),
    /// The caller's process runs in no unit of the person's manager.
    #[error("the caller runs in no unit of the person's service manager")]
    Outside,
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

/// The caller of `call`, identified, where it is the Console and runs as
/// user `uid`, the person the service serves: its process's group read
/// under `processes` (`/proc` on a machine).
///
/// # Errors
///
/// [`Refusal`] where it cannot be identified or is not the Console.
pub fn identify(
    connection: &mut Connection,
    call: &Message,
    uid: u32,
    processes: &Path,
) -> Result<Caller, Refusal> {
    let sender = call.sender().ok_or(Refusal::NoSender)?.to_string();
    let connection::Credentials { user, process } =
        connection.credentials(&sender, manager::PATIENCE)?;
    let placed = match atomos_peer::unit::whereabouts(user, &process, uid, processes)? {
        Whereabouts::Unit(placement) => placement,
        Whereabouts::Session(_) | Whereabouts::Elsewhere(_) => return Err(Refusal::Outside),
    };
    let object = manager::unit(connection, &placed.unit)?
        .ok_or_else(|| Refusal::Unloaded(placed.unit.clone()))?;
    // The manager's own word on where it runs that unit: the caller's group
    // is that unit's -- the manager's slices and the unit -- never a group
    // of the same name the caller made elsewhere in the person's tree.
    let group = manager::property(connection, &object, &service::CONTROL_GROUP)?;
    if group != in_the_manager(user, &placed) {
        return Err(Refusal::Elsewhere { unit: placed.unit });
    }
    let unit = atomos_systemd_client::unit::described(&object)
        .and_then(|call| call.on(connection, manager::PATIENCE))
        .map_err(manager::Error::from)?;
    unit::console(&unit, &atomos_peer::unit::app_unit(unit::CONSOLE_ID))?;
    // R22.35: the process placed is still there after the check.
    if atomos_syscall::process::pidfd_ended(&process) != Ok(false) {
        return Err(Refusal::Ended);
    }
    Ok(Caller { unit })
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

#[cfg(test)]
mod tests {
    use atomos_peer::unit::Placement;

    use super::in_the_manager;

    /// Verifies: R22.35. Technique: partition. Oracle: specification.
    ///
    /// The group the manager's `ControlGroup` must name for a caller's
    /// placement: the person's manager's own group, then each slice, then
    /// the unit -- for a unit in a slice and for one directly in the
    /// manager, as `init.scope` is.
    #[test]
    fn the_group_a_placement_names_is_the_manager_s_then_its_slices_then_its_unit() {
        let console = Placement {
            slices: vec!["app.slice".to_owned()],
            unit: "app-de.ts13.atomos.Console.service".to_owned(),
        };
        assert_eq!(
            in_the_manager(1000, &console),
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-de.ts13.atomos.Console.service"
        );
        let own = Placement {
            slices: Vec::new(),
            unit: "init.scope".to_owned(),
        };
        assert_eq!(
            in_the_manager(7, &own),
            "/user.slice/user-7.slice/user@7.service/init.scope"
        );
    }
}
