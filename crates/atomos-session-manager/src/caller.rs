// SPDX-License-Identifier: Apache-2.0

//! Who may ask the machine to suspend, power off or restart: the shell's
//! top bar alone, whose power menu asks it (roadmap M22.377), told by the
//! bus and proven by the kernel (rulebook R22.35, decision 0216).
//!
//! The session bus has every program of the person's session as a client,
//! and logind lets the session manager -- the person's own service -- take
//! the machine's actions that polkit grants it. Served to any client, the
//! session manager would pass that grant on to every program of the
//! person. So it serves `Suspend`, `Shutdown` and `Reboot` only to the
//! process of the shell's panel's unit ([`PANEL`]): a unit of the system's
//! service manager in the person's session slice, which the image installs
//! and nobody but root can start or change
//! ([`atomos_peer::unit::session_part`]). `Logout` ends nothing beyond the
//! person's own session and is served to every client, as is every
//! question (`CanSuspend`, `CanShutdown`, `CanReboot`).
//!
//! **How.** The bus says who sent a call by its unique name, and asked
//! (`GetConnectionCredentials`) it hands over the sender's user and a pidfd
//! of its process (`ProcessFD`, which `dbus-daemon` 1.16 and atomos's own
//! broker give): a descriptor that names that process whatever reuses its
//! number. The sender must run as the session manager's own user, and
//! `atomos-peer` reads the system unit the process runs in and checks it
//! is still there once read ([`atomos_peer::unit::system`]). A bus that
//! hands over no pidfd is refused: identity is never guessed from a
//! process number.
//!
//! **What it holds** (decision 0216): the unit is the system manager's,
//! whose groups the person cannot write; a process of the person's cannot
//! move itself into it.

use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::Value;
use atomos_peer::Refusal;
use atomos_peer::unit::{self, session_part};

/// The part of the shell whose unit alone may ask the machine's actions:
/// its top bar, whose power menu offers them
/// (`atomos_programs::SHELL_PARTS`).
pub const PANEL: &str = "panel";

/// The name of the unit that alone may ask the machine's actions:
/// `atomos-shell-panel.service`.
#[must_use]
pub fn panel_unit() -> String {
    session_part(atomos_programs::SHELL.name, PANEL)
}

/// Why a caller may not ask the machine's actions.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The call names no sender: the bus always names one.
    #[error("the call names no sender")]
    NoSender,
    /// The bus did not say who the sender is.
    #[error("the bus did not say who {sender} is")]
    Untold {
        /// The sender.
        sender: String,
        /// What failed.
        #[source]
        source: connection::Error,
    },
    /// The bus's answer names no user or no pidfd of the sender's process.
    #[error("the bus named no user and pidfd of {0}'s process")]
    Unnamed(String),
    /// The sender runs as another user than the session manager's.
    #[error("{sender} runs as user {uid}, not as the session's person")]
    Stranger {
        /// The sender.
        sender: String,
        /// Its user.
        uid: u32,
    },
    /// The sender's process could not be placed in a unit.
    #[error("{sender}'s unit could not be told")]
    Unplaced {
        /// The sender.
        sender: String,
        /// Why.
        #[source]
        source: Refusal,
    },
    /// The sender runs in another unit than the shell's top bar's.
    #[error(
        "{sender} runs in {unit}, not in the shell's top bar's {}",
        panel_unit()
    )]
    Elsewhere {
        /// The sender.
        sender: String,
        /// Its unit, or what it runs in where that is no unit's own.
        unit: String,
    },
}

/// Whether the sender of `call` may ask the machine's actions: asked of the
/// bus on `connection` within `within`, the sender running as `own` --
/// the session manager's user --, its process in the shell's top bar's
/// unit in user `uid`'s session slice, the processes' files read under
/// `processes` (`/proc` on a machine).
///
/// # Errors
///
/// [`Error`] for a sender that may not, or that the bus or the kernel
/// could not tell.
pub fn judged(
    connection: &mut Connection,
    call: &Message,
    own: u32,
    uid: u32,
    processes: &Path,
    within: Duration,
) -> Result<(), Error> {
    let sender = call.sender().ok_or(Error::NoSender)?.to_string();
    let untold = |source| Error::Untold {
        sender: sender.clone(),
        source,
    };
    let mut answer = Message::method_call(BUS_PATH, "GetConnectionCredentials")
        .and_then(|question| question.with_interface(BUS))
        .and_then(|question| question.with_destination(BUS.word()))
        .and_then(|question| question.with_body(vec![sender.as_str().into()]))
        .map_err(connection::Error::Message)
        .and_then(|question| connection.call(&question, within))
        .map_err(untold)?;
    let fds = answer.take_fds();
    let pidfd = credentials(answer.body().unwrap_or_default(), fds, &sender, own)?;
    let placement = unit::system(&pidfd, processes).map_err(|source| Error::Unplaced {
        sender: sender.clone(),
        source,
    })?;
    let panel = panel_unit();
    match placement {
        Some(placement) if placement.in_session(uid) == Some(panel.as_str()) => Ok(()),
        Some(placement) => Err(Error::Elsewhere {
            sender,
            unit: placement.unit,
        }),
        None => Err(Error::Elsewhere {
            sender,
            unit: "no unit of the system's".to_owned(),
        }),
    }
}

/// The pidfd, of `fds`, that the answer `body` of `GetConnectionCredentials`
/// about `sender` names, where it names user `uid`.
fn credentials(
    body: &[Value],
    fds: Vec<OwnedFd>,
    sender: &str,
    uid: u32,
) -> Result<OwnedFd, Error> {
    let unnamed = || Error::Unnamed(sender.to_owned());
    let Some(Value::Array(credentials)) = body.first() else {
        return Err(unnamed());
    };
    let inner = |key| credentials.entry(key).and_then(Value::variant);
    let (Some(Value::Uint32(user)), Some(Value::UnixFd(index))) =
        (inner("UnixUserID"), inner("ProcessFD"))
    else {
        return Err(unnamed());
    };
    if *user != uid {
        return Err(Error::Stranger {
            sender: sender.to_owned(),
            uid: *user,
        });
    }
    usize::try_from(*index)
        .ok()
        .and_then(|index| fds.into_iter().nth(index))
        .ok_or_else(unnamed)
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::path::Path;

    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use atomos_testkit::bus::{Bus, Configuration};
    use atomos_testkit::timeout::Timeout;

    use super::{Error, PANEL, credentials, judged, panel_unit};

    /// An answer of `GetConnectionCredentials` of `entries`.
    fn answer(entries: Vec<(&str, Value)>) -> Vec<Value> {
        let entries = entries
            .into_iter()
            .map(|(key, value)| (Value::from(key), Value::Variant(Box::new(value))))
            .collect();
        vec![Value::Array(
            Array::dictionary(Type::String, Type::Variant, entries).expect("a dictionary"),
        )]
    }

    /// A descriptor to hand over as a pidfd: the test reads only which one.
    fn descriptor() -> OwnedFd {
        std::fs::File::open("/dev/null").expect("opened").into()
    }

    #[test]
    fn the_panel_is_a_part_of_the_shell_s_and_its_unit_is_named_so() {
        assert!(atomos_programs::SHELL_PARTS.contains(&PANEL));
        assert_eq!(panel_unit(), "atomos-shell-panel.service");
    }

    #[test]
    fn the_credentials_name_the_pidfd_of_the_person_s_process_alone() {
        // Partition: the person's process with its pidfd; another user's;
        // no pidfd named, one named past those handed over, no user, and
        // an answer of no dictionary at all.
        let full = answer(vec![
            ("UnixUserID", Value::Uint32(1000)),
            ("ProcessFD", Value::UnixFd(1)),
        ]);
        assert!(credentials(&full, vec![descriptor(), descriptor()], ":1.4", 1000).is_ok());
        assert!(matches!(
            credentials(&full, vec![descriptor(), descriptor()], ":1.4", 1001),
            Err(Error::Stranger { sender, uid: 1000 }) if sender == ":1.4"
        ));
        assert!(matches!(
            credentials(&full, vec![descriptor()], ":1.4", 1000),
            Err(Error::Unnamed(sender)) if sender == ":1.4"
        ));
        for body in [
            answer(vec![("UnixUserID", Value::Uint32(1000))]),
            answer(vec![("ProcessFD", Value::UnixFd(0))]),
            vec![Value::Uint32(1000)],
            Vec::new(),
        ] {
            assert!(matches!(
                credentials(&body, vec![descriptor()], ":1.4", 1000),
                Err(Error::Unnamed(_))
            ));
        }
    }

    #[test]
    fn a_call_of_nobody_the_bus_can_name_is_refused() {
        // Partition: a call that names no sender -- never one the bus
        // routed --, and one whose sender has left the bus.
        let bus = Bus::configured("session-manager-caller", Configuration::session());
        let mut connection = bus.connect();
        let within = Timeout::Answer.duration();
        let call = Message::method_call("/org/gnome/SessionManager", "Suspend").expect("a call");
        assert!(matches!(
            judged(
                &mut connection,
                &call,
                1000,
                1000,
                Path::new("/proc"),
                within
            ),
            Err(Error::NoSender)
        ));
        let gone = call.with_sender(":1.999").expect("a sender");
        assert!(matches!(
            judged(&mut connection, &gone, 1000, 1000, Path::new("/proc"), within),
            Err(Error::Untold { sender, .. }) if sender == ":1.999"
        ));
    }
}
