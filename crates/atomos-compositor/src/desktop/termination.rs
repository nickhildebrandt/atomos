// SPDX-License-Identifier: GPL-3.0-or-later

//! How a client the compositor ends is ended: an application the person
//! chose Force Quit for ([`super::Desktop::force_quit`]) with every process
//! of its app's unit, a component of the shell that does not answer with
//! its process alone ([`super::liveness`]). Either way the process the
//! kernel named as the client connected is sent `SIGKILL` through its
//! pidfd, never by a bare process number, and the connection is closed, so
//! that windows a forked process holds go too (mutter#1822).
//!
//! **An app ends whole.** An app may have started many processes -- a storm
//! of them above all, which is when a person reaches for Force Quit -- and
//! a signal to the one that connected leaves the rest running. Where the
//! client's process runs in an app's unit of the person's own service
//! manager -- the app's own, an instance or a scope of it, directly in
//! `app.slice`, as [`atomos_peer::unit::Placement::app`] reads it -- the
//! whole unit is ended, every process of its control group and of every
//! group below it, by one write of the group's `cgroup.kill` (Linux 5.14):
//! the kernel kills them all, and no process forked meanwhile escapes it.
//! The unit is read from the control group the kernel names for the
//! client's own process (`/proc/<pid>/cgroup`, read by its pidfd and the
//! process still there once read: [`atomos_peer::unit::placed`]), never
//! from anything the client says -- its app ID, its title, its bus name.
//!
//! **Without starting anything, and without the bus.** A program started
//! to end the app -- a `systemctl stop` the person types -- needs the
//! processor, the memory and the process table the storm holds. The
//! compositor runs already, as the person, and the person's manager gives
//! the person's own processes their units' groups: the compositor writes
//! the file itself. Asking the manager to kill the unit (`KillUnit`, on
//! the open connection to the session's bus) was measured against it on a
//! build machine (systemd 257, dbus-daemon; measurement 0423): a unit of a
//! thousand processes was empty 8.6 to 11.4 ms after either on a quiet
//! bus, and under a flood of the session's bus by 256 connections 3.1 to
//! 3.3 s after `KillUnit` -- its call queued behind the flood --, and
//! 8.4 to 9.0 ms after `cgroup.kill`; a unit forking without end, 4.6 to
//! 4.8 s against 8.9 to 17.4 ms.
//!
//! **Only what is the app's own.** A process in a unit that holds more
//! than the app ends alone, as its window's program, and the rest of its
//! unit runs on:
//!
//! - **a terminal's shell** ([`atomos_peer::unit::is_terminal`]): a
//!   program started from a terminal runs in its shell's unit -- one unit
//!   a tab, the Console's host starts each tab's shell so --, beside the
//!   shell and every other program started in that tab, a window of
//!   another among them. The person sees the window go, and the terminal,
//!   the tab's shell and every other tab stay; what the program itself
//!   started from it stays too, in the shell's unit, as in GNOME, whose
//!   Force Quit signals one process;
//! - **any other unit of the person's manager that is no app's own** --
//!   a service of the session's, a unit in the apps' slice named as no
//!   app's -- and **anything outside it**: a session's scope, a unit of the
//!   system's manager, as a program started by a login outside the
//!   desktop runs in. The person sees the window go, and nothing else.
//!
//! Another unit of the same app -- another instance, a scope the app
//! made for a program of its own -- is not the window's, and is left. The
//! person sees the window go at once, with every window of its unit; an
//! app's service the image installs is then started again by the dock's
//! stand-in about 2 s later, as after any end of it (decision 0239), and,
//! started without `--gapplication-service`, shows its first window: the
//! app closes and opens anew. A scope, a launcher's among them, is not
//! started again.
//!
//! **Read once, as the client connects.** Where the process ran is read as
//! its connection is accepted ([`placed`]), by its pidfd, the process
//! still there once read, and kept with the client
//! ([`atomos_wayland::access::Placed`]), with the run of its app's unit:
//! its group's cgroup ID, which the kernel gives no other group while the
//! machine runs. So a client whose connecting process ended while a
//! process it forked holds its connection -- the case of mutter#1822 --
//! still ends with its whole unit, and a later run of the unit under the
//! same name, the app started again since, is never ended for it: its
//! group is another. The person's manager marks no run of its own units
//! readably to the person (no `user.invocation_id` on their groups,
//! systemd 257), and its `InvocationID` is the bus's to tell; the group's
//! cgroup ID is the kernel's, and changes with each run. The same read
//! names the app a connection counts against (roadmap M22.313).
//!
//! **The app a window is of.** The same read names the app each of the
//! client's windows is of ([`app_of`], `super::Window::app`): the app of
//! the unit its process ran in, never the app ID its toplevel sets, which
//! is whatever the client wrote. By it the shell's request raises an app
//! by its name, the shell is told each window's app -- what its dock and
//! its search take as the app running --, and the switcher groups a
//! window with its app's. A window that sets another app's ID is none of
//! that app's: its name never raises it, and it never makes that app run
//! for the shell, which then starts the app anew. A program started from a
//! terminal, in its shell's unit, is of no app, nor is one in any other
//! unit that is no app's own: such a window is told the shell as a
//! program of its own, by the process that made it
//! (`super::Window::program`). As the process is read by its pidfd, a
//! process number another process took since lends no unit. What this
//! does not hold: a program of the person's own that may ask the person's
//! service manager to start a unit or a scope names it, so may take an
//! app's unit's name and be of that app; the person's programs are one
//! user, and an app's confinement closes that, not this.
//!
//! Each end is a journal line that names what was ended: the app's unit,
//! or the process alone and why.

use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_app_id::AppId;
use atomos_journal::Priority;
use atomos_peer::unit::{self, APP_SLICE, Placement};
use atomos_peer::{Refusal, Roots, UserUnit, fdinfo};
use atomos_syscall::process::pidfd_send_signal;
use atomos_syscall_process::Errno;
use atomos_syscall_process::control_group::{self, Group};
use atomos_syscall_process::process::Signal;
use atomos_wayland::access::{Alone, AppRun, Placed};

use crate::shell::grant::PROCESSES;

/// How much of a client is ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Extent {
    /// Its app's whole unit, where its process ran in one as it connected;
    /// its process alone elsewhere: an application, at the person's Force
    /// Quit.
    App,
    /// Its process alone: a component of the shell, a unit of its own
    /// that the system's manager starts again.
    Process,
}

/// Where a client's process is placed and its app's unit ended: the
/// processes' files and the control groups' unified hierarchy -- the
/// machine's, `/proc` and `/sys/fs/cgroup`, unless a test names its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placing {
    /// The processes' files: `<pid>/cgroup` under it.
    pub processes: PathBuf,
    /// The control groups: a unit's group, and its `cgroup.kill`, under it.
    pub groups: PathBuf,
}

impl Placing {
    /// The machine's own.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            processes: PathBuf::from(PROCESSES),
            groups: Roots::machine().groups,
        }
    }
}

/// Where the process `process` ran as its client connected, for user
/// `uid`'s compositor, read under `placing`: `None` where it ended before
/// it was read, and nothing of it is left to read.
pub(crate) fn placed(process: &impl AsFd, uid: u32, placing: &Placing) -> Option<Placed> {
    placed_of(
        unit::placed(process, uid, &placing.processes),
        uid,
        &placing.groups,
    )
}

/// The app a client whose process ran where `placed` says as it
/// connected is of: the app whose own unit, an instance or a scope of it
/// that unit is, its ID as [`atomos_app_id::app_named`] reads it of the unit's name
/// and [`AppId`] takes it; none for a process anywhere else, one whose unit
/// could not be told, and one gone before it was read.
#[must_use]
pub(crate) fn app_of(placed: Option<&Placed>) -> Option<AppId> {
    match placed? {
        // A run is made only of a unit `Placement::app` read as an app's,
        // which reads its name so.
        Placed::App(run) => atomos_app_id::app_named(&run.unit)?.parse().ok(),
        Placed::Alone(_) => None,
    }
}

/// What a process `placed` places in user `uid`'s manager is ended of, an
/// app's run told by its group under `groups`.
fn placed_of(
    placed: Result<Option<Placement>, Refusal>,
    uid: u32,
    groups: &Path,
) -> Option<Placed> {
    let placement = match placed {
        Ok(Some(placement)) => placement,
        Ok(None) => return Some(Placed::Alone(Alone::Outside)),
        // Ended, waited for or not: what it was placed in cannot be read
        // of it any more.
        Err(Refusal::Gone | Refusal::Unnamed(fdinfo::Error::Ended)) => return None,
        Err(refusal) => return Some(Placed::Alone(Alone::Untold(atomos_error::said(&refusal)))),
    };
    Some(match placement.app() {
        // An app's unit is directly in the apps' slice, which
        // `Placement::app` holds it to.
        Ok(Some(_)) => {
            let group = atomos_peer::group_of(
                uid,
                &UserUnit {
                    slice: APP_SLICE,
                    name: &placement.unit,
                },
            );
            match run_of(groups, &group) {
                Ok(run) => Placed::App(AppRun {
                    unit: placement.unit,
                    group,
                    run,
                }),
                Err(error) => Placed::Alone(Alone::Untold(format!(
                    "the group of {} does not read: {}",
                    placement.unit,
                    atomos_error::said(&error)
                ))),
            }
        }
        // A terminal's shell runs directly in the apps' slice, where the
        // Console's host starts it.
        Ok(None)
            if placement.slices.iter().map(String::as_str).eq([APP_SLICE])
                && unit::is_terminal(&placement.unit) =>
        {
            Placed::Alone(Alone::Terminal(placement.unit))
        }
        Ok(None) | Err(_) => Placed::Alone(Alone::Shared(placement.path())),
    })
}

/// The run of the control group `group`, a path from the root of the
/// hierarchy at `groups`: its cgroup ID, the number of its directory.
fn run_of(groups: &Path, group: &str) -> Result<u64, std::io::Error> {
    std::fs::metadata(groups.join(group.trim_start_matches('/'))).map(|group| group.ino())
}

/// How the signal to a client's process went.
#[derive(Debug)]
pub(super) enum Signalled {
    /// `SIGKILL` sent through its process's pidfd.
    Sent,
    /// No process was named for it.
    Unnamed,
    /// Its process had ended already (`ESRCH`).
    Gone,
    /// The signal was refused.
    Failed(Errno),
}

impl Signalled {
    /// What the signal's answer says of it: a process already gone is no
    /// failure, any other refusal -- `EPERM` -- is.
    pub(super) fn of(signalled: Result<(), Errno>) -> Self {
        match signalled {
            Ok(()) => Self::Sent,
            Err(Errno::SRCH) => Self::Gone,
            Err(error) => Self::Failed(error),
        }
    }

    /// What was done, as a line says it.
    fn said(&self) -> String {
        match self {
            Self::Sent => "SIGKILL sent through the pidfd of its process".to_owned(),
            Self::Unnamed => "no process was named for it, so none is signalled".to_owned(),
            Self::Gone => "its process had ended already".to_owned(),
            Self::Failed(error) => format!(
                "SIGKILL could not be sent through the pidfd of its process: {}",
                atomos_error::said(error)
            ),
        }
    }
}

/// How the run of an app's unit a client connected from was ended.
#[derive(Debug)]
pub(super) enum RunEnded {
    /// Killed whole: `1` written to its group's `cgroup.kill`.
    Killed,
    /// Its group is gone: the run ended since.
    Over,
    /// Another run of the unit holds its name now: none is killed.
    Anew,
    /// Its group could not be told, for the reason held: none is killed.
    Untold(std::io::Error),
    /// Its group's `cgroup.kill` could not be written.
    Refused(std::io::Error),
}

impl RunEnded {
    /// The run `run` ended under the hierarchy at `groups`: where its group
    /// is still the one it connected from, killed whole.
    fn of(run: &AppRun, groups: &Path) -> Self {
        match run_of(groups, &run.group) {
            Ok(now) if now == run.run => match killed(groups, &run.group) {
                Ok(()) => Self::Killed,
                Err(error) => Self::Refused(error),
            },
            Ok(_) => Self::Anew,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::Over,
            Err(error) => Self::Untold(error),
        }
    }
}

/// What of an application was ended: its app's unit, and how, or its
/// process alone, and why.
#[derive(Debug)]
pub(super) enum Reached {
    /// Its app's unit, the run it connected from.
    App {
        /// The unit, as `app-org.gnome.Calculator.service`.
        unit: String,
        /// How that run was ended.
        ended: RunEnded,
    },
    /// Its process alone, for the reason held.
    Alone(Alone),
}

/// How a client was ended: what of it was reached, and how.
#[derive(Debug)]
pub(super) struct Termination {
    /// What of an application was reached; `None` for a process ended
    /// alone by [`Extent::Process`], or one gone before it was read.
    reached: Option<Reached>,
    /// How the signal to its process went.
    signalled: Signalled,
}

impl Termination {
    /// The client of `process` -- the pidfd the kernel named as it
    /// connected, where it has one --, which ran where `placed` says as it
    /// connected, ended to `extent`, its app's unit ended under the
    /// hierarchy at `groups`: the run of its app's unit it connected from
    /// first, in one write, then its process, wherever it runs by then,
    /// where it still runs. The caller closes its connection.
    pub(super) fn end(
        process: Option<BorrowedFd<'_>>,
        placed: Option<&Placed>,
        extent: Extent,
        groups: &Path,
    ) -> Self {
        let Some(process) = process else {
            return Self {
                reached: None,
                signalled: Signalled::Unnamed,
            };
        };
        let reached = match extent {
            Extent::App => placed.map(|placed| match placed {
                Placed::App(run) => Reached::App {
                    unit: run.unit.clone(),
                    ended: RunEnded::of(run, groups),
                },
                Placed::Alone(alone) => Reached::Alone(alone.clone()),
            }),
            Extent::Process => None,
        };
        Self {
            reached,
            signalled: Signalled::of(pidfd_send_signal(process.as_fd(), Signal::KILL)),
        }
    }

    /// How grave it is: `done` where it went as asked, a warning where the
    /// unit could not be told, an error where a process may be left
    /// running.
    pub(super) fn priority(&self, done: Priority) -> Priority {
        if matches!(self.signalled, Signalled::Failed(_))
            || matches!(
                self.reached,
                Some(Reached::App {
                    ended: RunEnded::Refused(_),
                    ..
                })
            )
        {
            Priority::Error
        } else if matches!(
            self.reached,
            Some(
                Reached::Alone(Alone::Untold(_))
                    | Reached::App {
                        ended: RunEnded::Untold(_),
                        ..
                    }
            )
        ) {
            done.min(Priority::Warning)
        } else {
            done
        }
    }

    /// What was done, as a line says it.
    pub(super) fn said(&self) -> String {
        let signalled = self.signalled.said();
        let what = match &self.reached {
            Some(Reached::App { unit, ended }) => match ended {
                RunEnded::Killed => format!(
                    "its app's unit {unit} killed whole through its control group; {signalled}"
                ),
                RunEnded::Over => format!(
                    "its app's unit {unit} had ended since it connected, so none is killed; its \
                     process alone: {signalled}"
                ),
                RunEnded::Anew => format!(
                    "its app's unit {unit} runs anew since it connected, and the new run is not \
                     killed; its process alone: {signalled}"
                ),
                RunEnded::Untold(error) => format!(
                    "the run of its app's unit {unit} could not be told: {}; its process alone: \
                     {signalled}",
                    atomos_error::said(error)
                ),
                RunEnded::Refused(error) => format!(
                    "its app's unit {unit} could not be killed through its control group: {}; \
                     its process alone: {signalled}",
                    atomos_error::said(error)
                ),
            },
            Some(Reached::Alone(alone)) => {
                let why = match alone {
                    Alone::Terminal(unit) => {
                        format!("its unit {unit} is a terminal's shell, which other programs share")
                    }
                    Alone::Shared(unit) => format!("its unit {unit} is no app's own"),
                    Alone::Outside => "it runs outside the person's own service manager".to_owned(),
                    Alone::Untold(why) => format!("its unit could not be told: {why}"),
                };
                format!("its process alone, as {why}: {signalled}")
            }
            None => signalled,
        };
        format!("{what}, and its connection closed")
    }
}

/// Every process of the control group `group`, a path from the root of
/// the hierarchy at `groups`, and of every group below it, killed by the
/// kernel: `1` written to its `cgroup.kill`, which is never made where it
/// is not there -- by the one home of the write, atomos-syscall-process's
/// [`Group::kill`], which the runner ends every program's group by too.
fn killed(groups: &Path, group: &str) -> Result<(), std::io::Error> {
    Group::at(groups.join(group.trim_start_matches('/')))
        .kill()
        .map_err(|error| match error {
            control_group::Error::Io { source, .. } => source,
            other => std::io::Error::other(other),
        })
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Path, PathBuf};

    use atomos_app_id::AppId;
    use atomos_journal::Priority;
    use atomos_peer::unit::{Error, Placement};
    use atomos_peer::{Refusal, fdinfo};
    use atomos_syscall_process::Errno;
    use atomos_wayland::access::{Alone, AppRun, Placed};

    use super::{
        Extent, Placing, Reached, RunEnded, Signalled, Termination, app_of, killed, placed,
        placed_of,
    };

    /// The placement of a unit in `slices` of the person's manager.
    fn placement(slices: &[&str], unit: &str) -> Placement {
        Placement {
            slices: slices.iter().map(|slice| (*slice).to_owned()).collect(),
            unit: unit.to_owned(),
        }
    }

    /// The group of `unit` in user 1000's apps' slice, from the root.
    fn app_group(unit: &str) -> String {
        format!("/user.slice/user-1000.slice/user@1000.service/app.slice/{unit}")
    }

    /// The directory of `group` under the hierarchy at `groups`, made, with
    /// an empty `cgroup.kill` where `killable`; its file.
    fn made(groups: &Path, group: &str, killable: bool) -> PathBuf {
        let directory = groups.join(group.trim_start_matches('/'));
        std::fs::create_dir_all(&directory).expect("a group");
        let kill = directory.join("cgroup.kill");
        if killable {
            std::fs::write(&kill, "").expect("its file");
        }
        kill
    }

    /// The run of the group whose `cgroup.kill` is `kill`: its number.
    fn run_at(kill: &Path) -> u64 {
        std::fs::metadata(kill.parent().expect("its group"))
            .expect("the group")
            .ino()
    }

    /// Requirement: an application's whole unit is ended only where its
    /// process runs in an app's unit directly in the apps' slice -- its
    /// own, an instance or a scope of it, a launcher's among them --, and
    /// then the run it connected from, told by its group's number; an
    /// app's unit whose group does not read ends its process alone.
    /// Technique: equivalence partitioning of the apps' placements.
    /// Oracle: systemd's "XDG Unit Naming Convention for Apps",
    /// the unit's group as systemd lays it
    /// (`user.slice/user-<uid>.slice/user@<uid>.service/<slice>/<unit>`),
    /// and its directory's number as stat(2) says it.
    #[test]
    fn an_app_s_own_unit_is_reached_whole_and_every_other_place_its_process_alone() {
        let groups = tempfile::tempdir().expect("a directory");
        for unit in [
            "app-org.gnome.Calculator.service",
            "app-org.gnome.Calculator@2.service",
            "app-org.gnome.Calculator-4c1d.scope",
            "app-gnome-org.gnome.Calculator-4c1d.scope",
        ] {
            let run = run_at(&made(groups.path(), &app_group(unit), false));
            assert_eq!(
                placed_of(
                    Ok(Some(placement(&["app.slice"], unit))),
                    1000,
                    groups.path()
                ),
                Some(Placed::App(AppRun {
                    unit: unit.to_owned(),
                    group: app_group(unit),
                    run,
                })),
                "{unit}"
            );
        }
        // An app's unit whose group is not there to read.
        let Some(Placed::Alone(Alone::Untold(why))) = placed_of(
            Ok(Some(placement(&["app.slice"], "app-org.x.Y.service"))),
            1000,
            groups.path(),
        ) else {
            panic!("an unread group is told")
        };
        assert!(
            why.starts_with("the group of app-org.x.Y.service does not read: "),
            "{why}"
        );
    }

    /// Requirement: a terminal's shell, any other unit and anything outside
    /// the person's manager end the process alone, a unit that does not
    /// read too, and a process gone before it was placed reaches nothing.
    /// Technique: equivalence partitioning of the placements that are no
    /// app's, each class's boundaries. Oracle: systemd's "XDG Unit Naming
    /// Convention for Apps" and the Console's host's naming of a shell's
    /// unit (`atomos_peer::unit::TERMINAL_PREFIX`).
    #[test]
    fn a_place_that_is_no_app_s_own_ends_its_process_alone() {
        let groups = tempfile::tempdir().expect("a directory");
        let terminal = format!("app-atomos-console-shell-{}.service", "0f".repeat(16));
        let alone = |slices: &[&str], unit: &str| {
            placed_of(Ok(Some(placement(slices, unit))), 1000, groups.path())
        };
        assert_eq!(
            alone(&["app.slice"], &terminal),
            Some(Placed::Alone(Alone::Terminal(terminal.clone())))
        );
        // A terminal's name in another slice is no terminal's: the Console's
        // host starts each shell in the apps' slice.
        assert_eq!(
            alone(&["session.slice"], &terminal),
            Some(Placed::Alone(Alone::Shared(format!(
                "session.slice/{terminal}"
            ))))
        );
        // A scope of a terminal's name is no terminal's: its unit is a
        // service. Named as no app's, in the apps' slice, it is shared.
        let scope = format!("app-atomos-console-shell-{}.scope", "0f".repeat(16));
        assert_eq!(
            alone(&["app.slice"], &scope),
            Some(Placed::Alone(Alone::Shared(format!("app.slice/{scope}"))))
        );
        for (slices, unit, path) in [
            (
                &["session.slice"][..],
                "atomos-portal.service",
                "session.slice/atomos-portal.service",
            ),
            (
                &["app.slice"][..],
                "firefox.service",
                "app.slice/firefox.service",
            ),
            (
                &["app.slice", "app-x.slice"][..],
                "app-org.x.y.service",
                "app.slice/app-x.slice/app-org.x.y.service",
            ),
            (&[][..], "init.scope", "init.scope"),
        ] {
            assert_eq!(
                alone(slices, unit),
                Some(Placed::Alone(Alone::Shared(path.to_owned()))),
                "{path}"
            );
        }
        assert_eq!(
            placed_of(Ok(None), 1000, groups.path()),
            Some(Placed::Alone(Alone::Outside))
        );
        assert_eq!(placed_of(Err(Refusal::Gone), 1000, groups.path()), None);
        assert_eq!(
            placed_of(
                Err(Refusal::Unnamed(fdinfo::Error::Ended)),
                1000,
                groups.path()
            ),
            None
        );
        assert_eq!(
            placed_of(
                Err(Refusal::Unplaced(Error::NotUnified)),
                1000,
                groups.path()
            ),
            Some(Placed::Alone(Alone::Untold(
                "the control group of the process that connected does not read: the process is \
                 in no group of the unified hierarchy"
                    .to_owned()
            )))
        );
    }

    /// Verifies: R22.88. Technique: partition. Oracle: systemd's "XDG Unit
    /// Naming Convention for Apps".
    ///
    /// A client is of the app whose own unit its process ran in -- the
    /// app's own, an instance, a scope, a launcher's scope --, and of none
    /// where it ran anywhere else, where its unit could not be told, or
    /// where it was gone before it was read.
    #[test]
    fn a_client_is_of_the_app_its_unit_names_and_of_none_elsewhere() {
        let groups = tempfile::tempdir().expect("a directory");
        for unit in [
            "app-org.gnome.Calculator.service",
            "app-org.gnome.Calculator@2.service",
            "app-org.gnome.Calculator-4c1d.scope",
            "app-gnome-org.gnome.Calculator-4c1d.scope",
        ] {
            let _run = made(groups.path(), &app_group(unit), false);
            let placed = placed_of(
                Ok(Some(placement(&["app.slice"], unit))),
                1000,
                groups.path(),
            );
            assert_eq!(
                app_of(placed.as_ref()).as_ref().map(AppId::as_str),
                Some("org.gnome.Calculator"),
                "{unit}"
            );
        }
        let terminal = format!("app-atomos-console-shell-{}.service", "0f".repeat(16));
        for placed in [
            Some(Placed::Alone(Alone::Terminal(terminal))),
            Some(Placed::Alone(Alone::Shared(
                "app.slice/firefox.service".to_owned(),
            ))),
            Some(Placed::Alone(Alone::Outside)),
            Some(Placed::Alone(Alone::Untold("why".to_owned()))),
            None,
        ] {
            assert_eq!(app_of(placed.as_ref()), None, "{placed:?}");
        }
    }

    /// The termination of a process that was `signalled`, where `reached`
    /// was reached.
    fn ended(reached: Option<Reached>, signalled: Signalled) -> Termination {
        Termination { reached, signalled }
    }

    /// Requirement: an end of an app's run says what was ended -- the run,
    /// or why not --; a process already gone is no failure, a run over or
    /// run anew since is none either, a group's write refused is an error
    /// the journal says, and a run that could not be told a warning.
    /// Technique: equivalence partitioning of the run's end. Oracle:
    /// `cgroup.kill`'s errors.
    #[test]
    fn an_end_says_what_it_reached_and_a_refusal_is_an_error() {
        let done = Priority::Notice;
        let app = |ended| {
            Some(Reached::App {
                unit: "app-org.x.Y.service".to_owned(),
                ended,
            })
        };
        let sent = || Signalled::of(Ok(()));
        let whole = ended(app(RunEnded::Killed), sent());
        assert_eq!(whole.priority(done), done);
        assert_eq!(
            whole.said(),
            "its app's unit app-org.x.Y.service killed whole through its control group; SIGKILL \
             sent through the pidfd of its process, and its connection closed"
        );
        let refused = ended(
            app(RunEnded::Refused(std::io::Error::from_raw_os_error(30))),
            sent(),
        );
        assert_eq!(refused.priority(done), Priority::Error);
        assert!(
            refused.said().starts_with(
                "its app's unit app-org.x.Y.service could not be killed through its control \
                 group: "
            ) && refused.said().ends_with(
                "; its process alone: SIGKILL sent through the pidfd of its process, and its \
                 connection closed"
            ),
            "{}",
            refused.said()
        );
        let over = ended(app(RunEnded::Over), Signalled::of(Err(Errno::SRCH)));
        assert_eq!(over.priority(done), done);
        assert_eq!(
            over.said(),
            "its app's unit app-org.x.Y.service had ended since it connected, so none is killed; \
             its process alone: its process had ended already, and its connection closed"
        );
        let anew = ended(app(RunEnded::Anew), sent());
        assert_eq!(anew.priority(done), done);
        assert_eq!(
            anew.said(),
            "its app's unit app-org.x.Y.service runs anew since it connected, and the new run is \
             not killed; its process alone: SIGKILL sent through the pidfd of its process, and \
             its connection closed"
        );
        let untold_run = ended(
            app(RunEnded::Untold(std::io::Error::from_raw_os_error(20))),
            sent(),
        );
        assert_eq!(untold_run.priority(done), Priority::Warning);
        assert!(
            untold_run
                .said()
                .starts_with("the run of its app's unit app-org.x.Y.service could not be told: "),
            "{}",
            untold_run.said()
        );
        let gone = ended(app(RunEnded::Killed), Signalled::of(Err(Errno::SRCH)));
        assert_eq!(gone.priority(done), done);
        assert!(
            gone.said()
                .ends_with("its process had ended already, and its connection closed")
        );
    }

    /// Requirement: an end of a process alone says why, an end with no
    /// reach says the signal alone; a signal refused is an error, a unit
    /// that could not be told a warning. Technique: equivalence
    /// partitioning of why a process ends alone, and of the signal's
    /// answer. Oracle: `pidfd_send_signal(2)`'s errors.
    #[test]
    fn an_end_of_a_process_alone_says_why_and_a_refused_signal_is_an_error() {
        let done = Priority::Notice;
        let sent = || Signalled::of(Ok(()));
        let terminal = ended(
            Some(Reached::Alone(Alone::Terminal("t.service".to_owned()))),
            sent(),
        );
        assert_eq!(terminal.priority(done), done);
        assert_eq!(
            terminal.said(),
            "its process alone, as its unit t.service is a terminal's shell, which other programs \
             share: SIGKILL sent through the pidfd of its process, and its connection closed"
        );
        let shared = ended(
            Some(Reached::Alone(Alone::Shared(
                "a.slice/u.service".to_owned(),
            ))),
            Signalled::of(Err(Errno::PERM)),
        );
        assert_eq!(shared.priority(done), Priority::Error);
        assert!(
            shared.said().starts_with(
                "its process alone, as its unit a.slice/u.service is no app's own: SIGKILL could \
                 not be sent through the pidfd of its process: "
            ),
            "{}",
            shared.said()
        );
        let outside = ended(Some(Reached::Alone(Alone::Outside)), sent());
        assert_eq!(outside.priority(done), done);
        assert!(outside.said().starts_with(
            "its process alone, as it runs outside the person's own service manager: "
        ));
        let untold = ended(
            Some(Reached::Alone(Alone::Untold("why".to_owned()))),
            sent(),
        );
        assert_eq!(untold.priority(done), Priority::Warning);
        assert_eq!(untold.priority(Priority::Error), Priority::Error);
        assert!(
            untold
                .said()
                .starts_with("its process alone, as its unit could not be told: why: ")
        );
        let part = ended(None, sent());
        assert_eq!(part.priority(Priority::Warning), Priority::Warning);
        assert_eq!(
            part.said(),
            "SIGKILL sent through the pidfd of its process, and its connection closed"
        );
        let unnamed = ended(None, Signalled::Unnamed);
        assert_eq!(unnamed.priority(done), done);
        assert_eq!(
            unnamed.said(),
            "no process was named for it, so none is signalled, and its connection closed"
        );
    }

    /// Requirement: a group is ended by `1` written to its `cgroup.kill`,
    /// and a group with no such file is refused, never given one.
    /// Technique: a directory standing for the hierarchy, its file there
    /// and not. Oracle: cgroups(7), "cgroup.kill".
    #[test]
    fn a_group_is_killed_by_its_file_which_is_never_made() {
        let root = tempfile::tempdir().expect("a directory");
        let group = root.path().join("user.slice/u.service");
        std::fs::create_dir_all(&group).expect("a group");
        std::fs::write(group.join("cgroup.kill"), "").expect("its file");
        killed(root.path(), "/user.slice/u.service").expect("killed");
        assert_eq!(
            std::fs::read_to_string(group.join("cgroup.kill")).expect("read"),
            "1"
        );
        let missing = killed(root.path(), "/user.slice/v.service").expect_err("no group");
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
        assert!(!root.path().join("user.slice/v.service").exists());
    }

    /// The test's own child, `sleep 60`, and a pidfd of it.
    fn a_child() -> (std::process::Child, std::os::fd::OwnedFd) {
        let child = atomos_testkit::run::orphanless("sleep")
            .arg("60")
            .spawn()
            .expect("a child");
        let pidfd = atomos_syscall::process::pidfd_open(
            atomos_syscall_process::process::Pid::from_raw(
                i32::try_from(child.id()).expect("a number"),
            )
            .expect("not zero"),
            atomos_syscall::process::PidfdFlags::empty(),
        )
        .expect("a pidfd");
        (child, pidfd)
    }

    /// The signal that ended `child`.
    fn its_signal(child: &mut std::process::Child) -> Option<i32> {
        std::os::unix::process::ExitStatusExt::signal(&child.wait().expect("its status"))
    }

    /// Requirement: a client with no process named ends nothing but its
    /// connection; a process ended to its own extent is signalled through
    /// its pidfd, and no group is written, though it ran in an app's unit.
    /// Technique: the test's own child, ended alone. Oracle: the child's
    /// end by `SIGKILL`, and the group's file unwritten.
    #[test]
    fn a_process_ended_alone_is_signalled_through_its_pidfd_and_no_group_written() {
        let groups = tempfile::tempdir().expect("a directory");
        let unit = "app-org.x.Y.service";
        let kill = made(groups.path(), &app_group(unit), true);
        let run = Placed::App(AppRun {
            unit: unit.to_owned(),
            group: app_group(unit),
            run: run_at(&kill),
        });
        let unnamed = Termination::end(None, Some(&run), Extent::App, groups.path());
        assert!(matches!(unnamed.signalled, Signalled::Unnamed));
        assert!(unnamed.reached.is_none());
        let (mut child, pidfd) = a_child();
        let ended = Termination::end(
            Some(pidfd.as_fd()),
            Some(&run),
            Extent::Process,
            groups.path(),
        );
        assert!(matches!(ended.signalled, Signalled::Sent), "{ended:?}");
        assert!(ended.reached.is_none());
        assert_eq!(its_signal(&mut child), Some(9));
        assert_eq!(std::fs::read_to_string(&kill).expect("read"), "");
    }

    /// Requirement: where a process ran is read once, as its client
    /// connects, by its pidfd -- nothing of a process ended by then --; its
    /// app's unit's run is ended whole at Force Quit, by `1` in its
    /// `cgroup.kill`, its process ended or not by then (a process it forked
    /// holding its connection). Technique: the test's own child, placed by
    /// a `cgroup` file of its number under a directory standing for the
    /// processes, its unit's group a directory standing for the hierarchy,
    /// the child ended before the end and before the read. Oracle: the
    /// files' contents and the child's end by `SIGKILL`.
    #[test]
    fn the_run_read_as_its_client_connected_is_ended_whole() {
        let unit = "app-org.x.Y.service";
        let group = app_group(unit);
        let processes = tempfile::tempdir().expect("a directory");
        let groups = tempfile::tempdir().expect("a directory");
        let placing = Placing {
            processes: processes.path().to_owned(),
            groups: groups.path().to_owned(),
        };
        let at_connect = |child: &std::process::Child, pidfd: &std::os::fd::OwnedFd| {
            atomos_testkit::peers::placed(processes.path(), child.id(), &group);
            placed(pidfd, 1000, &placing)
        };
        let force_quit = |pidfd: &std::os::fd::OwnedFd, placed: Option<&Placed>| {
            Termination::end(Some(pidfd.as_fd()), placed, Extent::App, groups.path())
        };
        // The same run, its file there: killed whole.
        let kill = made(groups.path(), &group, true);
        let (mut child, pidfd) = a_child();
        let read = at_connect(&child, &pidfd);
        assert_eq!(
            read,
            Some(Placed::App(AppRun {
                unit: unit.to_owned(),
                group: group.clone(),
                run: run_at(&kill),
            }))
        );
        let whole = force_quit(&pidfd, read.as_ref());
        assert!(
            matches!(
                whole.reached,
                Some(Reached::App {
                    ended: RunEnded::Killed,
                    ..
                })
            ),
            "{whole:?}"
        );
        assert!(matches!(whole.signalled, Signalled::Sent), "{whole:?}");
        assert_eq!(std::fs::read_to_string(&kill).expect("read"), "1");
        assert_eq!(its_signal(&mut child), Some(9));
        // The process that connected ended since, a process it forked
        // holding its connection: its run is killed whole all the same.
        std::fs::write(&kill, "").expect("emptied");
        let (mut child, pidfd) = a_child();
        let read = at_connect(&child, &pidfd);
        child.kill().expect("ended");
        assert_eq!(its_signal(&mut child), Some(9));
        let forked = force_quit(&pidfd, read.as_ref());
        assert!(
            matches!(
                forked.reached,
                Some(Reached::App {
                    ended: RunEnded::Killed,
                    ..
                })
            ),
            "{forked:?}"
        );
        assert!(matches!(forked.signalled, Signalled::Gone), "{forked:?}");
        assert_eq!(std::fs::read_to_string(&kill).expect("read"), "1");
        // Ended before it was read: nothing of it is read.
        assert_eq!(at_connect(&child, &pidfd), None);
    }

    /// Requirement: a run of the unit other than the one a client
    /// connected from is never ended for it -- a later run under the same
    /// name, none where the run is over --, a group whose file is not there
    /// is refused and one that cannot be told is said so, the process
    /// ended alone each time. Technique: the test's own child, placed as
    /// it connects, its group made anew, its file taken, its group gone,
    /// and a group behind a file. Oracle: the files and the child's end
    /// by `SIGKILL`.
    #[test]
    fn no_run_but_the_one_read_as_its_client_connected_is_ended() {
        let unit = "app-org.x.Y.service";
        let group = app_group(unit);
        let processes = tempfile::tempdir().expect("a directory");
        let groups = tempfile::tempdir().expect("a directory");
        let placing = Placing {
            processes: processes.path().to_owned(),
            groups: groups.path().to_owned(),
        };
        let at_connect = |child: &std::process::Child, pidfd: &std::os::fd::OwnedFd| {
            atomos_testkit::peers::placed(processes.path(), child.id(), &group);
            placed(pidfd, 1000, &placing)
        };
        let force_quit = |pidfd: &std::os::fd::OwnedFd, placed: Option<&Placed>| {
            Termination::end(Some(pidfd.as_fd()), placed, Extent::App, groups.path())
        };
        let kill = made(groups.path(), &group, true);
        // The unit runs anew under its name: its new group is not killed.
        let (mut child, pidfd) = a_child();
        let read = at_connect(&child, &pidfd);
        std::fs::remove_dir_all(kill.parent().expect("its group")).expect("removed");
        let anew = made(groups.path(), &group, true);
        let other = force_quit(&pidfd, read.as_ref());
        assert!(
            matches!(
                other.reached,
                Some(Reached::App {
                    ended: RunEnded::Anew,
                    ..
                })
            ),
            "{other:?}"
        );
        assert_eq!(std::fs::read_to_string(&anew).expect("read"), "");
        assert_eq!(its_signal(&mut child), Some(9));
        // Its file not there: refused, its process ended alone.
        let (mut child, pidfd) = a_child();
        std::fs::remove_file(&anew).expect("removed");
        let read = at_connect(&child, &pidfd);
        let refused = force_quit(&pidfd, read.as_ref());
        assert!(
            matches!(
                refused.reached,
                Some(Reached::App {
                    ended: RunEnded::Refused(_),
                    ..
                })
            ),
            "{refused:?}"
        );
        assert!(!anew.exists());
        assert_eq!(its_signal(&mut child), Some(9));
        // Its group gone since: the run is over.
        let (mut child, pidfd) = a_child();
        let read = at_connect(&child, &pidfd);
        std::fs::remove_dir_all(anew.parent().expect("its group")).expect("removed");
        let over = force_quit(&pidfd, read.as_ref());
        assert!(
            matches!(
                over.reached,
                Some(Reached::App {
                    ended: RunEnded::Over,
                    ..
                })
            ),
            "{over:?}"
        );
        assert_eq!(its_signal(&mut child), Some(9));
        // Its group not to be told: a file where a group above it is.
        let (mut child, pidfd) = a_child();
        let above = groups.path().join(group.trim_start_matches('/'));
        std::fs::create_dir_all(&above).expect("a group");
        std::fs::write(above.join("inner"), "").expect("a file");
        let blocked = Placed::App(AppRun {
            unit: unit.to_owned(),
            group: format!("{group}/inner/below"),
            run: 1,
        });
        let untold = force_quit(&pidfd, Some(&blocked));
        assert!(
            matches!(
                untold.reached,
                Some(Reached::App {
                    ended: RunEnded::Untold(_),
                    ..
                })
            ),
            "{untold:?}"
        );
        assert_eq!(its_signal(&mut child), Some(9));
    }
}
