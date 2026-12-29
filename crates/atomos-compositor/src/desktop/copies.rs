// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Whose copies outlive them: the programs whose copies the clipboard
//! history may keep after the program closes (D-20261224-1413-13), as the
//! compositor itself tells the program that copied.
//!
//! The history keeps what is copied for the programs that mark the
//! secrets they copy (`x-kde-passwordManagerHint`), atomos's own; a program
//! that marks none would leave a password copied in it to be pasted after
//! it closed. The owner's condition for keeping a program's copies is that
//! its secrets are told apart (D-20261226-2101); the coordinator's ruling
//! of 2026-12-27 on review 1 of block clipboardholder names the programs
//! that do not meet it in one table, [`UNKEPT`], each with its reason and
//! its end. A copy of such a program goes with it, as on any Wayland
//! desktop without a history.
//!
//! The program is told by the compositor, never by a name the client gives
//! (its windows' application id, or a type its copy offers): a component of
//! the shell by the access its unit granted it as it connected
//! (`shell::grant`), and every other client by the process the kernel
//! named as it connected, by its pidfd, and the app the unit its control
//! group is in names, as every service of atomos's tells an app
//! ([`atomos_peer::unit::Placement::app`], decision 0227): Chromium started
//! as an app runs in `app-org.chromium.Chromium.service`, or the scope of
//! its own it moves into. It is asked when the history gives its stand-in.
//! It fails closed: a client whose process the kernel did not name, a
//! process whose place cannot be read, and one in the person's manager
//! that runs as no app's own -- a terminal's shell and whatever it started,
//! Chromium as well, which nothing tells apart there -- keep nothing past
//! their end. Every app of atomos's runs in its own unit.

use std::os::fd::BorrowedFd;
use std::path::Path;

use atomos_peer::unit;
use atomos_wayland::access::Access;

/// A program whose copies the clipboard history keeps nothing of past its
/// end: its app id, why, and what ends the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Unkept {
    /// The app's id, as the unit its process runs in names it.
    pub(super) app: &'static str,
    /// Why its copies go with it.
    pub(super) reason: &'static str,
    /// What ends the row.
    pub(super) until: &'static str,
}

/// The programs whose copies go with them: the one table.
pub(super) const UNKEPT: &[Unkept] = &[Unkept {
    app: "org.chromium.Chromium",
    reason: "Chromium 156 marks nothing it copies on Linux (Ozone ignores MarkAsConfidential), \
             so its password manager's copies are told apart from no other: the owner's \
             condition of 2026-12-26 (D-20261226-2101) is not met",
    until: "lane copiedsecrets proves Chromium's password manager's copies told apart: \
            clip-1's follow-up, named in decision 0303's amendment of 2026-12-27",
}];

/// Whether copies of a client of `access`, connected by the process
/// `process` names -- its pidfd --, may outlive it, as user `uid`'s service
/// manager places that process, its files read under `processes` (`/proc`
/// on a machine): yes for a component of the shell, whose unit granted it
/// its role, and for an app [`UNKEPT`] does not name; no for every other.
#[must_use]
pub(super) fn outlive(
    access: &Access,
    process: Option<BorrowedFd<'_>>,
    uid: u32,
    processes: &Path,
) -> bool {
    matches!(access, Access::Shell(_))
        || process.is_some_and(|process| {
            unit::placed(&process, uid, processes)
                .ok()
                .flatten()
                .and_then(|placed| placed.app().ok().flatten())
                .is_some_and(|app| UNKEPT.iter().all(|row| row.app != app.as_str()))
        })
}

#[cfg(test)]
mod tests {
    //! Requirement: a copy of a program the compositor tells as Chromium
    //! goes with it, one of atomos's own stays, and one of a program it
    //! cannot tell goes too (D-20261224-1413-13, the coordinator's ruling of
    //! 2026-12-27 on review 1, finding 1). Technique: equivalence
    //! partitioning of the client's access and of where the process that
    //! copied runs, its group file written under a directory of the test's
    //! own. Oracle: the units systemd and Chromium name
    //! (`app-org.chromium.Chromium-<pid>.scope`, Chromium's
    //! `components/dbus/xdg/systemd.cc`).

    use std::fs;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::path::Path;

    use atomos_syscall::process::PidfdFlags;
    use atomos_wayland::access::{Access, SandboxIdentity};
    use atomos_wayland_protocols::role::ShellRole;

    use super::{UNKEPT, outlive};

    /// A pidfd of the test's own process.
    fn own_pidfd() -> OwnedFd {
        let pid = atomos_syscall::process::getpid()
            .unwrap_or_else(|errno| panic!("{}", atomos_error::said(&errno)));
        atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty())
            .unwrap_or_else(|errno| panic!("{}", atomos_error::said(&errno)))
    }

    /// Whether the test's own process, a public client's, its group file
    /// `group` or none, keeps its copies past its end.
    fn outlives(group: Option<&str>, uid: u32) -> bool {
        let processes =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        if let Some(group) = group {
            let own = processes.path().join(std::process::id().to_string());
            fs::create_dir(&own).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            fs::write(own.join("cgroup"), group)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        outlive(
            &Access::Public,
            Some(own_pidfd().as_fd()),
            uid,
            processes.path(),
        )
    }

    #[test]
    fn chromium_s_copies_go_with_it_and_atomos_s_own_stay() {
        let uid = 1000;
        let apps = format!("0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice");
        // Chromium, in the scope it moves itself into, and in its own unit.
        for unit in [
            "app-org.chromium.Chromium-2468389.scope",
            "app-org.chromium.Chromium.service",
        ] {
            assert!(!outlives(Some(&format!("{apps}/{unit}\n")), uid), "{unit}");
        }
        // An app of atomos's own.
        assert!(outlives(
            Some(&format!("{apps}/app-de.ts13.atomos.TextEditor.service\n")),
            uid
        ));
        // A component of the shell, by the role its unit granted.
        assert!(outlive(
            &Access::Shell(ShellRole::Panel),
            None,
            uid,
            Path::new("/nonexistent")
        ));
    }

    #[test]
    fn a_program_that_cannot_be_told_keeps_nothing_past_its_end() {
        let uid = 1000;
        let manager = format!("0::/user.slice/user-{uid}.slice/user@{uid}.service");
        for group in [
            // No group file: the place cannot be read.
            None,
            // A terminal's shell, and whatever it started -- Chromium too.
            Some(format!(
                "{manager}/app.slice/app-atomos-console-shell-0123456789abcdef0123456789abcdef.service\n"
            )),
            // In the apps' slice, named as no app's: never the host.
            Some(format!("{manager}/app.slice/chromium.service\n")),
            // Outside the person's manager: a login's scope.
            Some(format!("0::/user.slice/user-{uid}.slice/session-4.scope\n")),
        ] {
            assert!(!outlives(group.as_deref(), uid), "{group:?}");
        }
        // A client whose process the kernel did not name, public or a
        // sandbox's.
        for access in [
            Access::Public,
            Access::Sandboxed(SandboxIdentity::default()),
        ] {
            assert!(
                !outlive(&access, None, uid, Path::new("/nonexistent")),
                "{access:?}"
            );
        }
    }

    #[test]
    fn each_unkept_program_says_why_and_until_when() {
        assert_eq!(
            UNKEPT.iter().map(|row| row.app).collect::<Vec<_>>(),
            ["org.chromium.Chromium"]
        );
        for row in UNKEPT {
            assert!(
                row.app.parse::<atomos_peer::unit::AppId>().is_ok(),
                "{row:?}"
            );
            assert!(row.reason.contains("D-20261226-2101"), "{row:?}");
            assert!(row.until.contains("0303"), "{row:?}");
        }
    }
}
