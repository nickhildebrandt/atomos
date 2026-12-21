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
//! The unit is the manager's answer for that descriptor
//! (`GetUnitByPIDFD`, [`manager::unit_of`]): the unit whose control group
//! holds the process, by the process itself. A group the caller made below
//! its own unit's, under any name -- one that ends like the Console's
//! instance among them -- is its unit's still; and a process that ended is
//! no process the manager places. Roadmap M22.2's `atomos-peer` is to hold
//! this identification for every service.

use std::os::fd::OwnedFd;

use atomos_console_model::unit::{self, Unit};
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_dbus::value::Value;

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
    /// The service manager could not say what the caller's unit is.
    #[error("the service manager could not say what the caller's unit is")]
    Manager(#[from] manager::Error),
    /// The caller's process ended while it was identified: what holds its
    /// connection now was never placed in a unit.
    #[error("the caller ended while it was identified")]
    Ended,
}

/// The caller of `call`, identified, where it is the Console.
///
/// # Errors
///
/// [`Refusal`] where it cannot be identified or is not the Console.
pub fn identify(connection: &mut Connection, call: &Message) -> Result<Caller, Refusal> {
    let sender = call.sender().ok_or(Refusal::NoSender)?.to_string();
    let ask = Message::method_call(connection::BUS_PATH, "GetConnectionCredentials")
        .and_then(|ask| ask.with_interface(connection::BUS))
        .and_then(|ask| ask.with_destination(connection::BUS))
        .and_then(|ask| ask.with_body(vec![sender.into()]))
        .map_err(connection::Error::Message)?;
    let mut answer = connection.call(&ask, manager::PATIENCE)?;
    let (user, process) = credentials(&mut answer)?;
    same_user(user, atomos_syscall::process::getuid().as_raw())?;
    let unit = manager::unit_of(connection, &process)?;
    unit::console(&unit)?;
    // R22.35: the process placed is still there after the check.
    if atomos_syscall::process::pidfd_ended(&process) != Ok(false) {
        return Err(Refusal::Ended);
    }
    Ok(Caller { unit })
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
