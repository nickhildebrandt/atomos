// SPDX-License-Identifier: GPL-3.0-or-later

//! A role of the shell's granted by the unit that runs the process that
//! connected: the one way a client of the compositor's socket is given the
//! privileged globals of a component or of the greeter
//! (`atomos_wayland::access`).
//!
//! Each component is a system unit of its own, which the image installs:
//! `<program>-<word>.service` ([`atomos_peer::unit::session_part`]),
//! run as the person in the person's session slice
//! ([`atomos_peer::unit::session_slice`]) and started by the system's own
//! service manager with the session -- never by the compositor (decisions
//! D-20261222-2030, D-20261223-0720-3 and D-20261223-0822). So is the
//! greeter, the login screen a compositor in greeter mode serves:
//! `atomos-greeter.service` ([`atomos_peer::unit::session_program`]), run
//! as the greeter's account in that account's session slice (block
//! greeterunit; the coordinator's ruling of 2026-12-23 22:23, Q-652
//! answered); and so is the clipboard history, which keeps what was
//! copied after its program closed: `atomos-clipboard-history.service`,
//! run as the person in the person's session slice
//! (D-20261224-1413-13) -- one mechanism for every part of the desktop. Every
//! connection to the socket is judged once, as it is accepted and before
//! a byte of it is read: the kernel names the process that connected by
//! its pidfd and its user (`SO_PEERPIDFD`, `SO_PEERCRED`), and the
//! process's control group names its unit ([`atomos_peer::Caller::system_unit`],
//! the unit's own group alone, never one below it). A connection is a
//! component's -- or, served as a greeter's ([`Served::Greeter`]), the
//! greeter's -- where its user is the compositor's own and its unit is
//! that role's, directly in that user's session slice; every other is a
//! public client's, a judgment that fails among them (fail closed), which
//! a greeter's compositor serves not at all.
//!
//! **Why no other process passes** (the root-owned path of decision 0216):
//! the group of a system unit that delegates nothing, its `cgroup.procs`
//! among it, is root's, so no process of the user's moves itself into
//! it; only root makes a system unit or a drop-in of one, and no image has
//! a polkitd to let anybody else; `kernel.yama.ptrace_scope` is 1 where a
//! desktop session is configured (Q-577), under which a process traces
//! only what it started, and PID 1 starts every component, so no process
//! of the user's traces a component; and neither the shell, the
//! greeter nor the clipboard history starts a program (`atomos-shell`'s
//! `launch`, decision 0238), so everything in a role's group is that
//! role's program.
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
//! (CONTRIBUTING §15.18). The greeter's account has no person's processes:
//! its compositor and its login screen are all that run as it.

use std::path::Path;

use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENT_UNIT_UNKNOWN, COMPOSITOR_CONNECTION_CLOSED_UNREAD,
    COMPOSITOR_SHELL_PART_SERVED,
};
use atomos_peer::unit::{Placement, session_part, session_program};
use atomos_peer::{Caller, Refusal};
use atomos_wayland::access::Access;
use atomos_wayland_protocols::role::ShellRole;

use super::HandedRole;

/// Where the processes' files are read on a machine.
pub const PROCESSES: &str = "/proc";

/// What a compositor serves, and so grants by unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Served {
    /// A person's desktop: each of the shell's components and the clipboard
    /// history its role.
    Desktop,
    /// The login screen in greeter mode: the greeter its role, and nobody
    /// else anything.
    Greeter,
}

/// The unit a role is granted to: a component's own,
/// `atomos-shell-<word>.service`, the greeter's, `atomos-greeter.service`,
/// or the clipboard history's, `atomos-clipboard-history.service`; none
/// for a role no unit has.
#[must_use]
pub fn unit_of(role: HandedRole) -> Option<String> {
    match role {
        HandedRole::Greeter => Some(session_program(atomos_programs::GREETER.name)),
        HandedRole::ClipboardHistory => {
            Some(session_program(atomos_programs::CLIPBOARD_HISTORY.name))
        }
        _ => atomos_programs::SHELL_PARTS
            .contains(&role.word())
            .then(|| session_part(atomos_programs::SHELL.name, role.word())),
    }
}

/// The roles a compositor that serves `served` grants: a desktop's, each
/// of the shell's components and the clipboard history; a greeter's, the
/// greeter alone. Never the protected dialog's, which no unit is granted
/// ([`HandedRole`]).
fn granted_by(served: Served) -> Vec<HandedRole> {
    match served {
        Served::Desktop => atomos_programs::SHELL_PARTS
            .iter()
            .filter_map(|word| ShellRole::from_word(word))
            .filter_map(HandedRole::of)
            .chain([HandedRole::ClipboardHistory])
            .collect(),
        Served::Greeter => vec![HandedRole::Greeter],
    }
}

/// Whether a compositor that serves `served` grants `role` to a unit: the
/// one fact by which the session knows what it has -- the lock role's unit
/// among a desktop's parts is what makes the session lock itself
/// (`session::locking`).
#[must_use]
pub fn grants(served: Served, role: HandedRole) -> bool {
    granted_by(served).contains(&role)
}

/// The role whose unit `placement` is, where it is directly in user
/// `uid`'s session slice and the role is one a compositor that serves
/// `served` grants: a total function of the unit's name, and never the
/// protected dialog's role, which no unit is granted ([`HandedRole`]).
#[must_use]
pub fn role_of(placement: &Placement, uid: u32, served: Served) -> Option<HandedRole> {
    let unit = placement.in_session(uid)?;
    granted_by(served)
        .into_iter()
        .find(|role| unit_of(*role).as_deref() == Some(unit))
}

/// The access of the client `caller` names -- the process the kernel named
/// as its connection was accepted, or why it named none --, judged for the
/// compositor that runs as user `uid` and serves `served`, the processes'
/// files read under `processes` -- `None` for a client a greeter's
/// compositor refuses: every one that is not the greeter's --; and the
/// line to say of it, where there is one: a role's grant, a refusal, or a
/// judgment that could not be made. The caller is the one the connection
/// is served with: who connected is named once (decision 0216).
#[must_use]
pub fn access(
    caller: Result<&Caller, &Refusal>,
    uid: u32,
    served: Served,
    processes: &Path,
) -> (Option<Access>, Option<atomos_journal::Said>) {
    let refused;
    let judged = match caller.map(|caller| granted(caller, uid, served, processes)) {
        Ok(Ok(verdict)) => Ok(verdict),
        Ok(Err(refusal)) => {
            refused = refusal;
            Err(&refused)
        }
        Err(refusal) => Err(refusal),
    };
    let said = match (&judged, served) {
        (Ok(Some((role, pid))), _) => Some((
            Priority::Info,
            &COMPOSITOR_SHELL_PART_SERVED,
            format!(
                "{} is served, process {pid} of its unit {}",
                said_of(*role),
                unit_of(*role).unwrap_or_default()
            ),
        )),
        (Ok(None) | Err(Refusal::Gone), Served::Desktop) => None,
        (Err(refusal), Served::Desktop) => Some((
            Priority::Warning,
            &COMPOSITOR_CLIENT_UNIT_UNKNOWN,
            format!(
                "a client is served as a public one, as its unit could not be told: {}",
                atomos_error::said(refusal)
            ),
        )),
        (Ok(None), Served::Greeter) => Some((
            Priority::Notice,
            &COMPOSITOR_CONNECTION_CLOSED_UNREAD,
            GREETER_ALONE.to_owned(),
        )),
        (Err(refusal), Served::Greeter) => Some((
            Priority::Notice,
            &COMPOSITOR_CONNECTION_CLOSED_UNREAD,
            format!(
                "{GREETER_ALONE}, and the unit of this one could not be told: {}",
                atomos_error::said(refusal)
            ),
        )),
    };
    let access = match (judged, served) {
        (Ok(Some((role, _))), _) => Some(Access::Shell(role.shell_role())),
        (Ok(None) | Err(_), Served::Desktop) => Some(Access::Public),
        (Ok(None) | Err(_), Served::Greeter) => None,
    };
    (access, said)
}

/// What a greeter's compositor says of a connection it refuses: closed
/// before a byte of it is read.
pub const GREETER_ALONE: &str = "a connection is closed unread: a greeter's compositor serves \
                                 the login screen's unit alone";

/// The role as a line says it: the greeter, the clipboard history, or the
/// shell's component.
fn said_of(role: HandedRole) -> String {
    match role {
        HandedRole::Greeter => "the greeter".to_owned(),
        HandedRole::ClipboardHistory => "the clipboard history".to_owned(),
        _ => format!("the desktop shell's {}", role.word()),
    }
}

/// The role the process `caller` names is granted by a compositor that
/// serves `served`, and its number while it was judged: `None` for a
/// process of another user than `uid` or of a unit that is no such role's.
///
/// # Errors
///
/// [`Refusal`] where the process or its group cannot be told.
fn granted(
    caller: &Caller,
    uid: u32,
    served: Served,
    processes: &Path,
) -> Result<Option<(HandedRole, u32)>, Refusal> {
    if caller.user().uid() != uid {
        return Ok(None);
    }
    let judged = caller.system_unit_kept(processes)?;
    Ok(judged
        .verdict()
        .as_ref()
        .and_then(|placement| role_of(placement, uid, served))
        .map(|role| (role, judged.pid())))
}

#[cfg(test)]
mod tests {
    //! Requirement: a role of the shell's is granted to its component's
    //! unit, directly in the person's session slice, and the greeter's to
    //! the login screen's unit by a greeter's compositor alone, and to
    //! nothing else (D-20261222-2030, D-20261223-0720-3; block greeterunit;
    //! decision 0216's root-owned path).
    //! Technique: equivalence partitioning of the places a
    //! process can run in, and the judgment end to end over a real socket
    //! with the process's `cgroup` file written under a directory of the
    //! test's own. Oracle: the unit's name, `<program>-<word>.service`,
    //! and the slice's, `user-<uid>-session.slice`, as written once.

    use std::fs;
    use std::os::unix::net::UnixStream;
    use std::path::Path;

    use atomos_journal::Priority;
    use atomos_journal::message::compositor::{
        COMPOSITOR_CLIENT_UNIT_UNKNOWN, COMPOSITOR_CONNECTION_CLOSED_UNREAD,
        COMPOSITOR_SHELL_PART_SERVED,
    };
    use atomos_peer::Caller;
    use atomos_peer::unit::Placement;
    use atomos_wayland::access::Access;
    use atomos_wayland_protocols::role::ShellRole;

    use super::{GREETER_ALONE, HandedRole, Served, access, grants, role_of, unit_of};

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
            let unit = format!("{}-{word}.service", atomos_programs::SHELL.name);
            assert_eq!(unit_of(role), Some(unit.clone()));
            assert_eq!(
                role_of(&placed(&SESSION, &unit), 1000, Served::Desktop),
                Some(role)
            );
            // Another person's slice, the apps' slice, the person's slice
            // itself: none; and a greeter's compositor grants no part.
            assert_eq!(
                role_of(&placed(&SESSION, &unit), 1001, Served::Desktop),
                None
            );
            assert_eq!(
                role_of(
                    &placed(
                        &["user.slice", "user-1000.slice", "user-1000-app.slice"],
                        &unit
                    ),
                    1000,
                    Served::Desktop
                ),
                None
            );
            assert_eq!(
                role_of(
                    &placed(&["user.slice", "user-1000.slice"], &unit),
                    1000,
                    Served::Desktop
                ),
                None
            );
            assert_eq!(
                role_of(&placed(&["system.slice"], &unit), 1000, Served::Desktop),
                None
            );
            assert_eq!(
                role_of(&placed(&SESSION, &unit), 1000, Served::Greeter),
                None
            );
        }
        // A role no component has, and a name of no role: no grant.
        let shell = atomos_programs::SHELL.name;
        for unit in [
            format!("{shell}-lock.service"),
            format!("{shell}-input-method.service"),
            format!("{shell}.service"),
            format!("{shell}-panel.scope"),
            "app-de.ts13.atomos.DesktopShell.service".to_owned(),
            "atomos-greeter.service".to_owned(),
        ] {
            assert_eq!(
                role_of(&placed(&SESSION, &unit), 1000, Served::Desktop),
                None,
                "{unit}"
            );
        }
        // Roles no unit has.
        for role in [HandedRole::Lock, HandedRole::Launcher] {
            assert_eq!(unit_of(role), None, "{role:?}");
        }
    }

    /// Verifies: R22.34. Technique: partition. Oracle: specification.
    ///
    /// What a compositor grants is what a unit is granted by it: a
    /// desktop's, each of the shell's parts and the clipboard history; a
    /// greeter's, the greeter alone; the lock no compositor's yet, until
    /// the lock screen's unit has it (roadmap M22.109).
    #[test]
    fn a_compositor_grants_the_roles_its_units_are_granted_by_it() {
        for (role, desktop, greeter) in [
            (HandedRole::Panel, true, false),
            (HandedRole::Overview, true, false),
            (HandedRole::Switcher, true, false),
            (HandedRole::CloseDialog, true, false),
            (HandedRole::ClipboardHistory, true, false),
            (HandedRole::Greeter, false, true),
            (HandedRole::Lock, false, false),
        ] {
            assert_eq!(grants(Served::Desktop, role), desktop, "{role:?}");
            assert_eq!(grants(Served::Greeter, role), greeter, "{role:?}");
        }
    }

    /// The greeter's account's session slice, of user 990.
    const GREETER_SESSION: [&str; 3] = ["user.slice", "user-990.slice", "user-990-session.slice"];

    #[test]
    fn the_greeter_is_granted_to_the_login_screen_s_unit_by_a_greeter_s_compositor_alone() {
        let unit = "atomos-greeter.service";
        assert_eq!(unit_of(HandedRole::Greeter).as_deref(), Some(unit));
        assert_eq!(
            role_of(&placed(&GREETER_SESSION, unit), 990, Served::Greeter),
            Some(HandedRole::Greeter)
        );
        // A desktop's compositor grants it nowhere; nor does a greeter's
        // in another user's slice, in the account's own slice, in a session's
        // place or elsewhere.
        assert_eq!(
            role_of(&placed(&GREETER_SESSION, unit), 990, Served::Desktop),
            None
        );
        for (slices, uid) in [
            (&GREETER_SESSION[..], 991),
            (&["user.slice", "user-990.slice"][..], 990),
            (&["system.slice"][..], 990),
            (&[][..], 990),
        ] {
            assert_eq!(
                role_of(&placed(slices, unit), uid, Served::Greeter),
                None,
                "{slices:?} {uid}"
            );
        }
        // Another unit of the account's session, the compositor's own among
        // them, and a part's.
        for other in [
            "atomos-greeter-session.service",
            "atomos-shell-panel.service",
            "atomos-greeter-x.service",
        ] {
            assert_eq!(
                role_of(&placed(&GREETER_SESSION, other), 990, Served::Greeter),
                None,
                "{other}"
            );
        }
    }

    /// Requirement: D-20261224-1413-13 (the clipboard history keeps what
    /// was copied, a program of its own) and decision 0303, item 6 (its
    /// role alone reads the selections). Technique: equivalence
    /// partitioning of the places and the compositors. Oracle: the unit's
    /// name, `atomos-clipboard-history.service`, as written once.
    #[test]
    fn the_clipboard_history_is_granted_to_its_own_unit_by_a_desktop_s_compositor_alone() {
        let unit = "atomos-clipboard-history.service";
        assert_eq!(unit_of(HandedRole::ClipboardHistory).as_deref(), Some(unit));
        assert_eq!(
            role_of(&placed(&SESSION, unit), 1000, Served::Desktop),
            Some(HandedRole::ClipboardHistory)
        );
        // A greeter's compositor grants it nowhere; nor does a desktop's in
        // another person's slice, the person's own slice or the apps'.
        assert_eq!(
            role_of(&placed(&SESSION, unit), 1000, Served::Greeter),
            None
        );
        for (slices, uid) in [
            (&SESSION[..], 1001),
            (&["user.slice", "user-1000.slice"][..], 1000),
            (
                &["user.slice", "user-1000.slice", "user-1000-app.slice"][..],
                1000,
            ),
        ] {
            assert_eq!(
                role_of(&placed(slices, unit), uid, Served::Desktop),
                None,
                "{slices:?} {uid}"
            );
        }
        // A unit of a similar name is none.
        for other in [
            "atomos-shell-clipboard-history.service",
            "atomos-clipboard-history-x.service",
            "atomos-clipboard.service",
        ] {
            assert_eq!(
                role_of(&placed(&SESSION, other), 1000, Served::Desktop),
                None,
                "{other}"
            );
        }
    }

    /// The access the test's own process is given on a socket pair, its
    /// `cgroup` file `group` under a directory of the test's own, judged
    /// for user `uid` by a compositor that serves `served`.
    fn judged(
        group: Option<&str>,
        uid: u32,
        served: Served,
    ) -> (Option<Access>, Option<atomos_journal::Said>) {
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
        access(Caller::of(&near).as_ref(), uid, served, processes.path())
    }

    #[test]
    fn a_process_of_the_panel_s_unit_is_served_as_the_panel_and_said() {
        let uid = atomos_syscall::process::getuid().as_raw();
        let shell = atomos_programs::SHELL.name;
        let group = format!(
            "0::/user.slice/user-{uid}.slice/user-{uid}-session.slice/{shell}-panel.service\n"
        );
        let (access, said) = judged(Some(&group), uid, Served::Desktop);
        assert_eq!(access, Some(Access::Shell(ShellRole::Panel)));
        let (priority, message, line) = said.unwrap_or_else(|| panic!("no line"));
        assert_eq!(
            (priority, message.name),
            (Priority::Info, COMPOSITOR_SHELL_PART_SERVED.name)
        );
        // The part, its process and its unit.
        assert_eq!(
            line,
            format!(
                "the desktop shell's panel is served, process {} of its unit \
                 {shell}-panel.service",
                std::process::id()
            )
        );
    }

    #[test]
    fn a_process_of_the_clipboard_history_s_unit_is_served_as_it_and_said() {
        let uid = atomos_syscall::process::getuid().as_raw();
        let group = format!(
            "0::/user.slice/user-{uid}.slice/user-{uid}-session.slice/atomos-clipboard-history.service\n"
        );
        let (access, said) = judged(Some(&group), uid, Served::Desktop);
        assert_eq!(access, Some(Access::Shell(ShellRole::ClipboardHistory)));
        assert_eq!(
            said,
            Some((
                Priority::Info,
                &COMPOSITOR_SHELL_PART_SERVED,
                format!(
                    "the clipboard history is served, process {} of its unit \
                     atomos-clipboard-history.service",
                    std::process::id()
                )
            ))
        );
    }

    #[test]
    fn a_process_of_the_login_screen_s_unit_is_served_as_the_greeter_and_said() {
        let uid = atomos_syscall::process::getuid().as_raw();
        let group = format!(
            "0::/user.slice/user-{uid}.slice/user-{uid}-session.slice/atomos-greeter.service\n"
        );
        let (access, said) = judged(Some(&group), uid, Served::Greeter);
        assert_eq!(access, Some(Access::Shell(ShellRole::Greeter)));
        assert_eq!(
            said,
            Some((
                Priority::Info,
                &COMPOSITOR_SHELL_PART_SERVED,
                format!(
                    "the greeter is served, process {} of its unit atomos-greeter.service",
                    std::process::id()
                )
            ))
        );
        // The panel's unit, to a greeter's compositor: refused, unread.
        let panel = format!(
            "0::/user.slice/user-{uid}.slice/user-{uid}-session.slice/atomos-shell-panel.service\n"
        );
        assert_eq!(
            judged(Some(&panel), uid, Served::Greeter),
            (
                None,
                Some((
                    Priority::Notice,
                    &COMPOSITOR_CONNECTION_CLOSED_UNREAD,
                    GREETER_ALONE.to_owned()
                ))
            )
        );
        assert_eq!(
            GREETER_ALONE,
            "a connection is closed unread: a greeter's compositor serves the login screen's \
             unit alone"
        );
    }

    #[test]
    fn any_other_process_is_a_public_client() {
        let uid = atomos_syscall::process::getuid().as_raw();
        // Of no component's unit: public, and nothing said.
        let app = format!(
            "0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-org.x.service\n"
        );
        assert_eq!(
            judged(Some(&app), uid, Served::Desktop),
            (Some(Access::Public), None)
        );
        // To a greeter's compositor, refused, and said.
        assert_eq!(
            judged(Some(&app), uid, Served::Greeter),
            (
                None,
                Some((
                    Priority::Notice,
                    &COMPOSITOR_CONNECTION_CLOSED_UNREAD,
                    GREETER_ALONE.to_owned()
                ))
            )
        );
        // Of the panel's unit, but another user's than the compositor's:
        // the kernel's word for the connection is no person of this
        // session.
        let other = uid.wrapping_add(1);
        let shell = atomos_programs::SHELL.name;
        let panel = format!(
            "0::/user.slice/user-{other}.slice/user-{other}-session.slice/{shell}-panel.service\n"
        );
        assert_eq!(
            judged(Some(&panel), other, Served::Desktop),
            (Some(Access::Public), None)
        );
    }

    #[test]
    fn a_process_whose_unit_cannot_be_told_is_a_public_client_and_said() {
        let uid = atomos_syscall::process::getuid().as_raw();
        let (access, said) = judged(None, uid, Served::Desktop);
        assert_eq!(access, Some(Access::Public));
        let (priority, message, line) = said.unwrap_or_else(|| panic!("no line"));
        assert_eq!(
            (priority, message.name),
            (Priority::Warning, COMPOSITOR_CLIENT_UNIT_UNKNOWN.name)
        );
        assert!(
            line.starts_with("a client is served as a public one, as its unit could not be told: "),
            "{line}"
        );
        // To a greeter's compositor, refused, and why said.
        let (access, said) = judged(None, uid, Served::Greeter);
        assert_eq!(access, None);
        let (priority, message, line) = said.unwrap_or_else(|| panic!("no line"));
        assert_eq!(
            (priority, message.name),
            (Priority::Notice, COMPOSITOR_CONNECTION_CLOSED_UNREAD.name)
        );
        assert!(
            line.starts_with(&format!(
                "{GREETER_ALONE}, and the unit of this one could not be told: "
            )),
            "{line}"
        );
        // Nobody named at the connection -- the kernel's refusal, for a
        // descriptor that is no socket --: public, and that refusal said.
        let file =
            tempfile::tempfile().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (access, said) = super::access(
            Caller::of(&file).as_ref(),
            uid,
            Served::Desktop,
            Path::new(super::PROCESSES),
        );
        assert_eq!(access, Some(Access::Public));
        let (_, _, line) = said.unwrap_or_else(|| panic!("no line"));
        assert!(
            line.ends_with("as its unit could not be told: the kernel could not say who connected: Socket operation on non-socket (os error 88)"),
            "{line}"
        );
        assert!(Path::new(super::PROCESSES).is_absolute());
    }
}
