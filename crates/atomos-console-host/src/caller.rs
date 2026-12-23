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

use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_console_model::unit;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_dbus::value::Value;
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
    /// The bus handed no descriptor of the caller's process.
    #[error("the bus handed no descriptor of the caller's process")]
    NoDescriptor,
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

/// The caller of `call`, identified, where it is the Console: its process's
/// group read under `processes` (`/proc` on a machine).
///
/// # Errors
///
/// [`Refusal`] where it cannot be identified or is not the Console.
pub fn identify(
    connection: &mut Connection,
    call: &Message,
    processes: &Path,
) -> Result<Caller, Refusal> {
    let sender = call.sender().ok_or(Refusal::NoSender)?.to_string();
    let ask = Message::method_call(connection::BUS_PATH, "GetConnectionCredentials")
        .and_then(|ask| ask.with_interface(connection::BUS))
        .and_then(|ask| ask.with_destination(connection::BUS))
        .and_then(|ask| ask.with_body(vec![sender.into()]))
        .map_err(connection::Error::Message)?;
    let mut answer = connection.call(&ask, manager::PATIENCE)?;
    let (user, process) = credentials(&mut answer)?;
    same_user(user, atomos_syscall::process::getuid().as_raw())?;
    let placed = atomos_peer::unit::placed(&process, user, processes)?.ok_or(Refusal::Outside)?;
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

/// Whether `user`, the caller's, is `own`, the service's.
fn same_user(user: u32, own: u32) -> Result<(), Refusal> {
    (user == own).then_some(()).ok_or(Refusal::OtherUser(user))
}

/// The user and the process descriptor `answer`, the bus's answer to
/// `GetConnectionCredentials`, names.
fn credentials(answer: &mut Message) -> Result<(u32, OwnedFd), Refusal> {
    let (user, index) = {
        let body = answer.body().map_err(connection::Error::Message)?;
        let credentials = body.first().and_then(Value::array);
        let user = credentials
            .and_then(|credentials| credentials.entry("UnixUserID"))
            .and_then(Value::variant)
            .and_then(Value::uint32);
        let index = credentials
            .and_then(|credentials| credentials.entry("ProcessFD"))
            .and_then(Value::variant)
            .and_then(Value::unix_fd);
        (user, index)
    };
    let index = index
        .and_then(|index| usize::try_from(index).ok())
        .ok_or(Refusal::NoDescriptor)?;
    let process = answer
        .take_fds()
        .into_iter()
        .nth(index)
        .ok_or(Refusal::NoDescriptor)?;
    Ok((user.ok_or(Refusal::NoDescriptor)?, process))
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};

    use super::{Refusal, credentials, same_user};

    /// The bus's answer to `GetConnectionCredentials` with `entries`, and
    /// `fds` beside it.
    fn answer(entries: Vec<(&str, Value)>, fds: Vec<OwnedFd>) -> Message {
        // A call as one that came: with its serial.
        let call = Message::method_call("/org/freedesktop/DBus", "GetConnectionCredentials")
            .and_then(|call| call.encode(std::num::NonZeroU32::MIN))
            .and_then(|bytes| Message::read(&bytes))
            .expect("a call");
        let dictionary = Array::dictionary(
            Type::String,
            Type::Variant,
            entries
                .into_iter()
                .map(|(key, value)| (key.into(), Value::Variant(Box::new(value))))
                .collect(),
        )
        .expect("a{sv}");
        Message::method_return(&call)
            .and_then(|answer| answer.with_body(vec![Value::Array(dictionary)]))
            .expect("an answer")
            .with_fds(fds)
    }

    fn own() -> OwnedFd {
        let pid = atomos_syscall::process::getpid().expect("ours");
        atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
            .expect("a pidfd")
    }

    #[test]
    fn the_credentials_name_a_user_and_a_process_by_descriptor() {
        let mut full = answer(
            vec![
                ("UnixUserID", 1000_u32.into()),
                ("ProcessFD", Value::UnixFd(0)),
            ],
            vec![own()],
        );
        let (user, process) = credentials(&mut full).expect("credentials");
        assert_eq!(user, 1000);
        // The descriptor handed back is the one the answer carried: a pidfd
        // of this process.
        let information = std::fs::read_to_string(format!(
            "/proc/self/fdinfo/{}",
            std::os::fd::AsRawFd::as_raw_fd(&process)
        ))
        .expect("the descriptor's information");
        assert!(
            information.contains(&format!("\nPid:\t{}\n", std::process::id())),
            "{information}"
        );
        // No descriptor named, one named that did not come, no user.
        for mut lacking in [
            answer(
                vec![("UnixUserID", 1000_u32.into()), ("ProcessID", 1_u32.into())],
                Vec::new(),
            ),
            answer(
                vec![
                    ("UnixUserID", 1000_u32.into()),
                    ("ProcessFD", Value::UnixFd(3)),
                ],
                vec![own()],
            ),
            answer(vec![("ProcessFD", Value::UnixFd(0))], vec![own()]),
        ] {
            assert!(matches!(
                credentials(&mut lacking),
                Err(Refusal::NoDescriptor)
            ));
        }
    }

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
