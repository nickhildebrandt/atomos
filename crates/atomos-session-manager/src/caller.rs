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
//! ([`Connection::credentials`]) it hands over the sender's user and a
//! pidfd of its process (`ProcessFD`, which `dbus-daemon` 1.16 and atomos's
//! own broker give): a descriptor that names that process whatever reuses
//! its number. A bus that hands over no pidfd is refused: identity is never
//! guessed from a process number. The caller is then admitted by
//! `atomos-peer`, the one judge of who may call a service (decision 0216
//! as amended on 2026-12-23): a process of the panel's unit directly in its
//! user's session slice ([`atomos_peer::Rule::SystemUnit`]), still there
//! once judged, and of the person the session manager serves
//! ([`atomos_peer::PersonService`], the person's-user bound) -- by the user
//! the bus names the sender's.
//!
//! **What it holds** (decision 0216): the unit is the system manager's,
//! whose groups the person cannot write; a process of the person's cannot
//! move itself into it.

use std::time::Duration;

use atomos_dbus::connection::{self, Connection, Credentials};
use atomos_dbus::message::Message;
use atomos_peer::unit::session_part;
use atomos_peer::{PersonService, Refusal, Roots, Rule, SystemUnit};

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

atomos_error::error! {
    /// Why a caller may not ask the machine's actions.
    #[derive(Debug)]
    pub enum Error {
        /// The call names no sender: the bus always names one.
        #[error("the call names no sender")]
        NoSender,
        /// The bus did not say who the sender is, or handed no pidfd of its
        /// process.
        #[error("the bus did not say who {sender} is")]
        Untold {
            /// The sender.
            sender: String,
            /// What failed.
            #[source]
            source: connection::Error,
        },
        /// The sender is not admitted: no process of the shell's top bar's
        /// unit, of another user than the session's person, or its place
        /// could not be read.
        #[error("{sender} may not ask")]
        Unadmitted {
            /// The sender.
            sender: String,
            /// Why.
            #[source]
            source: Refusal,
        },
    }
}

/// Whether the sender of `call` may ask the machine's actions: asked of the
/// bus on `connection` within `within`, and admitted ([`admitted`]) as of
/// the person `person` -- the session manager's own user --, the files
/// that say where its process runs read under `roots`.
///
/// # Errors
///
/// [`Error`] for a sender that may not, or that the bus could not tell.
pub fn judged(
    connection: &mut Connection,
    call: &Message,
    person: u32,
    roots: &Roots,
    within: Duration,
) -> Result<(), Error> {
    let sender = call.sender().ok_or(Error::NoSender)?.to_string();
    let told = connection
        .credentials(&sender, within)
        .map_err(|source| Error::Untold {
            sender: sender.clone(),
            source,
        })?;
    admitted(&told, person, roots).map_err(|source| Error::Unadmitted { sender, source })
}

/// Whether the process the bus's credentials `told` name may ask the
/// machine's actions of the person `person`'s session manager: a process of
/// the shell's top bar's unit ([`panel_unit`]) directly in its user's
/// session slice, that user the person, judged under `roots`.
///
/// # Errors
///
/// [`Refusal::Unserved`] for a caller of another user than `person`,
/// [`Refusal::Unadmitted`] for a process outside the top bar's unit, and
/// the refusals of a process or a file that cannot be read.
pub fn admitted(told: &Credentials, person: u32, roots: &Roots) -> Result<(), Refusal> {
    let panel = panel_unit();
    let rules = [Rule::SystemUnit(SystemUnit::Own(&panel))];
    PersonService::new(person, &rules)
        .admitted_pidfd(&told.process, told.uid, roots)
        .map(drop)
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::path::Path;

    use atomos_dbus::connection::Credentials;
    use atomos_dbus::message::Message;
    use atomos_peer::{Refusal, Roots, Stranger};
    use atomos_testkit::bus::{Bus, Configuration};
    use atomos_testkit::peers::{own_uid, written};
    use atomos_testkit::timeout::Timeout;

    use super::{Error, PANEL, admitted, judged, panel_unit};

    /// This process, as the bus would hand its pidfd over.
    fn own_pidfd() -> OwnedFd {
        let pid = atomos_syscall::process::getpid().expect("ours");
        atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
            .expect("a pidfd")
    }

    /// Roots under `at` in which this process runs in the top bar's unit
    /// of user `uid`'s session slice.
    fn panel_of(at: &Path, uid: u32) -> Roots {
        let group = atomos_peer::unit::session_group(uid, &panel_unit());
        let written = written(at, (uid, std::process::id()), &[&group], None);
        Roots {
            groups: written.groups,
            users: written.users,
            sessions: written.sessions,
        }
    }

    #[test]
    fn the_panel_is_a_part_of_the_shell_s_and_its_unit_is_named_so() {
        assert!(atomos_programs::SHELL_PARTS.contains(&PANEL));
        assert_eq!(panel_unit(), "atomos-shell-panel.service");
    }

    /// Verifies: R23.15, REQ-PERM-290. Technique: partition -- the top bar's
    /// process of the person; the top bar's process of another user, in
    /// that user's session slice, named so by the bus. Oracle:
    /// specification -- the person's-user bound (coretech-r46 B1): the
    /// session manager takes the machine's actions from its person's top
    /// bar alone, never from another user's, though that user's top bar
    /// is the unit its rule names.
    #[test]
    fn a_caller_of_another_user_is_refused_the_machine_s_actions() {
        let directory = tempfile::tempdir().expect("a directory");
        let person = own_uid();
        let other = person.wrapping_add(1);
        let told = |uid| Credentials {
            uid,
            process: own_pidfd(),
        };
        let roots = panel_of(&directory.path().join("person"), person);
        assert!(admitted(&told(person), person, &roots).is_ok());
        // Another user's top bar, at the person's session manager.
        let roots = panel_of(&directory.path().join("other"), other);
        let refused = admitted(&told(other), person, &roots).expect_err("another user's");
        assert!(
            matches!(refused, Refusal::Unserved { rule: 0, user } if user == Stranger::of(other)),
            "{refused:?}"
        );
        // The control: that user's own session manager takes it.
        assert!(admitted(&told(other), other, &roots).is_ok());
    }

    /// Verifies: R23.15. Technique: partition -- the person's process in
    /// the top bar's unit of another user's session slice, in an app's
    /// unit, and in a group whose processes do not read. Oracle:
    /// specification -- the shell's top bar of the person's own session
    /// slice alone may ask the machine's actions.
    #[test]
    fn a_process_outside_the_person_s_top_bar_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let person = own_uid();
        let told = Credentials {
            uid: person,
            process: own_pidfd(),
        };
        let others = panel_of(&directory.path().join("other"), person.wrapping_add(1));
        assert!(matches!(
            admitted(&told, person, &others),
            Err(Refusal::Unadmitted { .. })
        ));
        let app = format!(
            "/user.slice/user-{person}.slice/user@{person}.service/app.slice/app-org.x.service"
        );
        let written = written(
            &directory.path().join("app"),
            (person, std::process::id()),
            &[&app],
            Some("active"),
        );
        let roots = Roots {
            groups: written.groups,
            users: written.users,
            sessions: written.sessions,
        };
        assert!(matches!(
            admitted(&told, person, &roots),
            Err(Refusal::Unadmitted { .. })
        ));
        let roots = panel_of(&directory.path().join("unread"), person);
        let group = atomos_peer::unit::session_group(person, &panel_unit());
        std::fs::write(
            roots
                .groups
                .join(group.trim_start_matches('/'))
                .join("cgroup.procs"),
            "forty-two\n",
        )
        .expect("written");
        assert!(matches!(
            admitted(&told, person, &roots),
            Err(Refusal::Unlisted { .. })
        ));
    }

    #[test]
    fn a_call_of_nobody_the_bus_can_name_is_refused() {
        // Partition: a call that names no sender -- never one the bus
        // routed --, and one whose sender has left the bus.
        let bus = Bus::configured("session-manager-caller", Configuration::session());
        let mut connection = bus.connect();
        let within = Timeout::Answer.duration();
        let roots = Roots::machine();
        let call = Message::method_call("/org/gnome/SessionManager", "Suspend").expect("a call");
        assert!(matches!(
            judged(&mut connection, &call, 1000, &roots, within),
            Err(Error::NoSender)
        ));
        let gone = call.with_sender(":1.999").expect("a sender");
        assert!(matches!(
            judged(&mut connection, &gone, 1000, &roots, within),
            Err(Error::Untold { sender, .. }) if sender == ":1.999"
        ));
    }
}
