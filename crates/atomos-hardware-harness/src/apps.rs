// SPDX-License-Identifier: Apache-2.0

//! The person's apps, started anew through their service manager, so that
//! a claim finds each in a state it knows: its first view, in front, with
//! the keyboard's focus (decision 0263; the claims `app-motion` and
//! `click-after-drag`).
//!
//! **Why a restart.** The compositor gives the focus to a window only for
//! an input the person made, or to a window when it is first shown
//! (`desktop/activation.rs`): a program in the background cannot raise
//! another's window, and the harness is such a program. A window the app
//! shows anew is in front and focused, and it shows the app's first view,
//! whatever the person did in it before. Each app of the desktop is a
//! unit of the person's own service manager, its own unit
//! (`atomos_app_id::app_unit`, decision 0239), so the restart is that
//! manager's `RestartUnit` -- what the person's `systemctl --user restart`
//! asks -- asked as every claim asks that manager, on its private socket
//! and done at its job's end ([`crate::manager`]).
//!
//! **The person** is the one whose session the compositor runs in: the
//! user of its control group's `user-<uid>.slice`, read as the claim
//! the app claims read it ([`crate::starts::person`]).

use atomos_dbus::connection::Error as Bus;

use crate::machine::Machine;
use crate::manager::{self, Manager};
use crate::memory;
use crate::session;
use crate::starts;

atomos_error::error! {
    /// Why an app was not started anew.
    #[derive(Debug)]
    pub enum Error {
        /// No compositor runs in a person's slice, so no person's session is
        /// there.
        #[error("no compositor runs in a person's session")]
        NoSession,
        /// The person's manager was not reached, or did not start the app
        /// anew.
        #[error(transparent)]
        Manager(#[from] manager::Error),
    }
}

impl Error {
    /// Whether what the claim needs is not there -- no person's session, or
    /// no such app on the machine -- so that its steps are unmet rather
    /// than invalid (decision 0263).
    #[must_use]
    pub fn absent(&self) -> bool {
        match self {
            Self::NoSession => true,
            Self::Manager(manager::Error::Unanswered {
                source: Bus::Refused { name, .. },
                ..
            }) => name == manager::NO_SUCH_UNIT.word(),
            Self::Manager(_) => false,
        }
    }
}

/// The person at the screen: the user whose slice the first compositor of
/// the session runs in; none where no compositor runs in a person's slice.
#[must_use]
pub fn person(machine: &Machine) -> Option<u32> {
    session::compositors(machine)
        .into_iter()
        .filter_map(|pid| memory::group_of(machine, pid))
        .find_map(|group| starts::person(&group))
}

/// The app `identifier` of the person at `machine`'s screen started anew
/// by the person's own manager: its unit's job done.
///
/// # Errors
///
/// [`Error::NoSession`], or [`Error::Manager`] naming what the manager did
/// not do.
pub fn restarted(machine: &Machine, identifier: &str) -> Result<(), Error> {
    let uid = person(machine).ok_or(Error::NoSession)?;
    Manager::of(machine, uid)?.restart(&atomos_app_id::app_unit(identifier))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_dbus::connection::Error as Bus;

    use super::{Error, person, restarted};
    use crate::machine::Machine;
    use crate::manager::tests::{Played, played};
    use crate::manager::{self, NO_SUCH_UNIT};
    use crate::session::COMPOSITOR;

    /// A machine whose compositor runs as process 4229 in the slice of
    /// the person 1000, under the kit's directory, whose path is short
    /// wherever it lies (a socket's path holds 107 bytes).
    fn seated() -> (atomos_testkit::shallow::Directory, Machine) {
        let directory = atomos_testkit::shallow::directory("apps").expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/proc/4229")).expect("laid out");
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/4229/exe")).expect("linked");
        std::fs::write(
            machine.path("/proc/4229/cgroup"),
            "0::/user.slice/user-1000.slice/session-2.scope\n",
        )
        .expect("written");
        (directory, machine)
    }

    /// Verifies: the person is the user of the slice the compositor runs
    /// in; none where no compositor runs, or its group names no person.
    /// Technique: partition. Oracle: the cgroup v2 path's `user-<uid>.slice`.
    #[test]
    fn the_person_is_the_user_whose_slice_the_compositor_runs_in() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        assert_eq!(person(&machine), None);
        assert!(matches!(
            restarted(&machine, "de.ts13.atomos.Clocks"),
            Err(Error::NoSession)
        ));
        std::fs::create_dir_all(machine.path("/proc/4229")).expect("laid out");
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/4229/exe")).expect("linked");
        std::fs::write(
            machine.path("/proc/4229/cgroup"),
            "0::/system.slice/x.service\n",
        )
        .expect("written");
        assert_eq!(person(&machine), None);
        let (_seated, machine) = seated();
        assert_eq!(person(&machine), Some(1000));
    }

    /// Verifies: an app is started anew by the person's manager, its job
    /// done, under its own unit's name; a manager that is not there, or
    /// whose job failed, is said as it failed. Technique: state transition.
    /// Oracle: org.freedesktop.systemd1(5).
    #[test]
    fn an_app_is_started_anew_by_the_person_s_manager() {
        let (_directory, machine) = seated();
        let unreached = restarted(&machine, "de.ts13.atomos.Clocks").expect_err("no manager");
        assert!(
            matches!(unreached, Error::Manager(manager::Error::Unreached { .. })),
            "{unreached:?}"
        );
        assert!(!unreached.absent());
        let served = played(&machine, Played::Running);
        restarted(&machine, "de.ts13.atomos.Clocks").expect("started anew");
        assert_eq!(
            served.join().expect("the played manager"),
            ["Subscribe", "RestartUnit"]
        );
        let (_directory, machine) = seated();
        let served = played(&machine, Played::Failing);
        let failed = restarted(&machine, "de.ts13.atomos.Clocks").expect_err("failed");
        assert_eq!(
            atomos_error::said(&failed),
            "app-de.ts13.atomos.Clocks.service's job ended failed"
        );
        assert!(!failed.absent());
        served.join().expect("the played manager");
    }

    /// Verifies: only no session, or a unit the manager does not know, is
    /// an app that is not there. Technique: partition. Oracle:
    /// org.freedesktop.systemd1(5)'s `NoSuchUnit`.
    #[test]
    fn only_no_session_or_no_such_unit_is_an_app_not_there() {
        assert!(Error::NoSession.absent());
        let refused = |name: &str| {
            Error::Manager(manager::Error::Unanswered {
                method: "RestartUnit",
                source: Bus::Refused {
                    name: name.to_owned(),
                    text: "no".to_owned(),
                },
            })
        };
        assert!(refused(NO_SUCH_UNIT.word()).absent());
        assert!(!refused("org.freedesktop.DBus.Error.AccessDenied").absent());
    }
}
