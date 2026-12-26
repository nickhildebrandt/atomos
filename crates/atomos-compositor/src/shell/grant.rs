// SPDX-License-Identifier: GPL-3.0-or-later

//! A role of the shell's granted by the unit that runs the process that
//! connected: the one way a client of the compositor's socket is given the
//! privileged globals of a component (`atomos_wayland::access`).
//!
//! Each component is a system unit of its own, which the image installs:
//! `atomos-shell-<word>.service` ([`atomos_peer::unit::session_part`]),
//! run as the person in the person's session slice
//! ([`atomos_peer::unit::session_slice`]) and started by the system's own
//! service manager with the session -- never by the compositor (decisions
//! D-20261222-2030, D-20261223-0720-3 and D-20261223-0822). Every
//! connection to the socket is judged once, as it is accepted and before
//! a byte of it is read: the kernel names the process that connected by
//! its pidfd and its user (`SO_PEERPIDFD`, `SO_PEERCRED`), and the
//! process's control group names its unit ([`atomos_peer::Caller::system_unit`],
//! the unit's own group alone, never one below it). A connection is a
//! component's where its user is the compositor's own -- the person's --
//! and its unit is that component's, directly in that person's session
//! slice; every other is a public client's, a judgment that fails among
//! them (fail closed).
//!
//! **Why no other process passes** (the root-owned path of decision 0216):
//! the group of a system unit that delegates nothing, its `cgroup.procs`
//! among it, is root's, so no process of the person's moves itself into
//! it; only root makes a system unit or a drop-in of one, and no image has
//! a polkitd to let anybody else; `kernel.yama.ptrace_scope` is 2, so no
//! process of the person's traces a component; and the shell forks nothing
//! (`atomos-shell`'s `launch`, decision 0238), so everything in a
//! component's group is the shell's program.
//!
//! **What is left** (the coordinator's ruling of 2026-12-24 on review
//! finding 4): a component runs as the person, so whatever the person's
//! own processes write and a component reads is a way to act as that
//! component through a fault of its reader. Two remain: the person's
//! settings database, `~/.config/dconf/user`, bound read-only into each
//! component and read by GLib's GVDB, which every process of hers may
//! rewrite; and what her processes send on her session bus, read by
//! GDBus. No file a component writes is hers to fill: the fonts a component
//! draws with are the image's, and no cache of her home is bound in: the
//! image's own font cache is, built last over the finished image
//! (CONTRIBUTING §15.18).

use std::os::unix::net::UnixStream;
use std::path::Path;

use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENT_UNIT_UNKNOWN, COMPOSITOR_SHELL_PART_SERVED,
};
use atomos_peer::unit::{Placement, session_part};
use atomos_peer::{Caller, Refusal};
use atomos_wayland::access::Access;
use atomos_wayland_protocols::role::ShellRole;

use super::HandedRole;

/// Where the processes' files are read on a machine.
pub const PROCESSES: &str = "/proc";

/// The component whose unit `placement` is, where it is directly in user
/// `uid`'s session slice: a total function of the unit's name, and never
/// the protected dialog's role, which no unit is granted ([`HandedRole`]).
#[must_use]
pub fn role_of(placement: &Placement, uid: u32) -> Option<HandedRole> {
    let unit = placement.in_session(uid)?;
    atomos_programs::SHELL_PARTS
        .into_iter()
        .find(|word| session_part(atomos_programs::SHELL.name, word) == unit)
        .and_then(ShellRole::from_word)
        .and_then(HandedRole::of)
}

/// The access of the client that connected on `stream`, judged for the
/// compositor that runs as user `uid`, the processes' files read under
/// `processes`; and the line to say of it, where there is one: a
/// component's grant, or a judgment that could not be made.
#[must_use]
pub fn access(
    stream: &UnixStream,
    uid: u32,
    processes: &Path,
) -> (Access, Option<atomos_journal::Said>) {
    match granted(stream, uid, processes) {
        Ok(Some((role, pid))) => (
            Access::Shell(role.shell_role()),
            Some((
                Priority::Info,
                &COMPOSITOR_SHELL_PART_SERVED,
                format!(
                    "the shell's {} is served, process {pid} of its unit {}",
                    role.word(),
                    session_part(atomos_programs::SHELL.name, role.word())
                ),
            )),
        ),
        Ok(None) | Err(Refusal::Gone) => (Access::Public, None),
        Err(refusal) => (
            Access::Public,
            Some((
                Priority::Warning,
                &COMPOSITOR_CLIENT_UNIT_UNKNOWN,
                format!(
                    "a client is served as a public one, as its unit could not be told: {}",
                    atomos_error::said(&refusal)
                ),
            )),
        ),
    }
}

/// The component the process at the other end of `stream` is, and its
/// number while it was judged: `None` for a process of another user than
/// `uid` or of a unit that is no component's.
///
/// # Errors
///
/// [`Refusal`] where the process or its group cannot be told.
fn granted(
    stream: &UnixStream,
    uid: u32,
    processes: &Path,
) -> Result<Option<(HandedRole, u32)>, Refusal> {
    let caller = Caller::of(stream)?;
    if caller.user().uid() != uid {
        return Ok(None);
    }
    let judged = caller.system_unit(processes)?;
    Ok(judged
        .verdict()
        .as_ref()
        .and_then(|placement| role_of(placement, uid))
        .map(|role| (role, judged.pid())))
}

#[cfg(test)]
mod tests {
    //! Requirement: a role of the shell's is granted to its component's
    //! unit, directly in the person's session slice, and to nothing else
    //! (D-20261222-2030, D-20261223-0720-3; decision 0216's root-owned path).
    //! Technique: equivalence partitioning of the places a
    //! process can run in, and the judgment end to end over a real socket
    //! with the process's `cgroup` file written under a directory of the
    //! test's own. Oracle: the unit's name, `atomos-shell-<word>.service`,
    //! and the slice's, `user-<uid>-session.slice`, as written once.

    use std::fs;
    use std::os::unix::net::UnixStream;
    use std::path::Path;

    use atomos_journal::Priority;
    use atomos_journal::message::compositor::{
        COMPOSITOR_CLIENT_UNIT_UNKNOWN, COMPOSITOR_SHELL_PART_SERVED,
    };
    use atomos_peer::unit::Placement;
    use atomos_wayland::access::Access;
    use atomos_wayland_protocols::role::ShellRole;

    use super::{HandedRole, access, role_of};

    fn placed(slices: &[&str], unit: &str) -> Placement {
        Placement {
            slices: slices.iter().map(|slice| (*slice).to_owned()).collect(),
            unit: unit.to_owned(),
        }
    }

    const SESSION: [&str; 3] = ["user.slice", "user-1000.slice", "user-1000-session.slice"];

    #[test]
    fn each_component_is_granted_to_its_own_unit_in_the_session_slice_alone() {
        for (word, role) in atomos_programs::SHELL_PARTS.into_iter().zip([
            HandedRole::Panel,
            HandedRole::Overview,
            HandedRole::Switcher,
        ]) {
            let unit = format!("atomos-shell-{word}.service");
            assert_eq!(role_of(&placed(&SESSION, &unit), 1000), Some(role));
            // Another person's slice, the apps' slice, the person's slice
            // itself: none.
            assert_eq!(role_of(&placed(&SESSION, &unit), 1001), None);
            assert_eq!(
                role_of(
                    &placed(
                        &["user.slice", "user-1000.slice", "user-1000-app.slice"],
                        &unit
                    ),
                    1000
                ),
                None
            );
            assert_eq!(
                role_of(&placed(&["user.slice", "user-1000.slice"], &unit), 1000),
                None
            );
            assert_eq!(role_of(&placed(&["system.slice"], &unit), 1000), None);
        }
        // A role no component has, and a name of no role: no grant.
        for unit in [
            "atomos-shell-lock.service",
            "atomos-shell-input-method.service",
            "atomos-shell.service",
            "atomos-shell-panel.scope",
            "app-de.ts13.atomos.Shell.service",
        ] {
            assert_eq!(role_of(&placed(&SESSION, unit), 1000), None, "{unit}");
        }
    }

    /// The access the test's own process is given on a socket pair, its
    /// `cgroup` file `group` under a directory of the test's own, judged
    /// for user `uid`.
    fn judged(group: Option<&str>, uid: u32) -> (Access, Option<atomos_journal::Said>) {
        let processes =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let pid = std::process::id().to_string();
        if let Some(group) = group {
            let own = processes.path().join(&pid);
            fs::create_dir(&own).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            fs::write(own.join("cgroup"), group)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let (near, _far) =
            UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        access(&near, uid, processes.path())
    }

    #[test]
    fn a_process_of_the_panel_s_unit_is_served_as_the_panel_and_said() {
        let uid = atomos_syscall::process::getuid().as_raw();
        let group = format!(
            "0::/user.slice/user-{uid}.slice/user-{uid}-session.slice/atomos-shell-panel.service\n"
        );
        let (access, said) = judged(Some(&group), uid);
        assert_eq!(access, Access::Shell(ShellRole::Panel));
        let (priority, message, line) = said.unwrap_or_else(|| panic!("no line"));
        assert_eq!(
            (priority, message.name),
            (Priority::Info, COMPOSITOR_SHELL_PART_SERVED.name)
        );
        // The part, its process and its unit.
        assert_eq!(
            line,
            format!(
                "the shell's panel is served, process {} of its unit atomos-shell-panel.service",
                std::process::id()
            )
        );
    }

    #[test]
    fn any_other_process_is_a_public_client() {
        let uid = atomos_syscall::process::getuid().as_raw();
        // Of no component's unit: public, and nothing said.
        let app = format!(
            "0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-org.x.service\n"
        );
        assert_eq!(judged(Some(&app), uid), (Access::Public, None));
        // Of the panel's unit, but another user's than the compositor's:
        // the kernel's word for the connection is no person of this
        // session.
        let other = uid.wrapping_add(1);
        let panel = format!(
            "0::/user.slice/user-{other}.slice/user-{other}-session.slice/atomos-shell-panel.service\n"
        );
        assert_eq!(judged(Some(&panel), other), (Access::Public, None));
    }

    #[test]
    fn a_process_whose_unit_cannot_be_told_is_a_public_client_and_said() {
        let uid = atomos_syscall::process::getuid().as_raw();
        let (access, said) = judged(None, uid);
        assert_eq!(access, Access::Public);
        let (priority, message, line) = said.unwrap_or_else(|| panic!("no line"));
        assert_eq!(
            (priority, message.name),
            (Priority::Warning, COMPOSITOR_CLIENT_UNIT_UNKNOWN.name)
        );
        assert!(
            line.starts_with("a client is served as a public one, as its unit could not be told: "),
            "{line}"
        );
        assert!(Path::new(super::PROCESSES).is_absolute());
    }
}
