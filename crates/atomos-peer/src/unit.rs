// SPDX-License-Identifier: Apache-2.0

//! The unit a process runs in, of a person's own service manager: read
//! from the process's control group (`/proc/<pid>/cgroup`), the process
//! named by a pidfd and still there once read -- how a service of the
//! person's own tells which app asks it (decision 0227), where a system
//! service, which sees no other user's `/proc`, asks the unit's group
//! instead ([`crate::judged`]).
//!
//! **The format** (cgroups(7), "/proc/pid/cgroup"): one line per hierarchy,
//! `<id>:<controllers>:<path>`; the unified hierarchy of cgroup v2, the one
//! systemd mounts, is the line `0::<path>`. A person's manager runs as
//! `user@<uid>.service` in `user-<uid>.slice` of `user.slice`, and every
//! unit it starts has its group below: slices, then the unit, then -- for
//! a unit that delegates -- groups of the unit's own.
//!
//! **What it holds, and what it does not.** Within one user the group is a
//! hurdle, not a boundary ([`crate`]): a process of the person's that runs
//! unconfined may move itself into any unit's group of the person's
//! manager. A unit read here restricts -- a process in an app's unit is
//! that app, and is held to what the app may -- and grants nothing a
//! process of the same user could not take anyway.
//!
//! **It fails closed.** A process is an app's only in that app's own
//! unit, `app-atomos-<id>@<n>.service` below [`APP_SLICE`] -- nested in
//! slices of its own there too, as systemd places a template's instance
//! with no `Slice=`, in the slice of its template's escaped prefix
//! (`app.slice/app-app\x2datomos\x2d<id>.slice/...`). Anything else
//! in the apps' slice -- a scope, another manager's naming of an app -- and
//! an app's unit anywhere else is refused, never read as the host: a
//! placement the launcher (roadmap M22.3) did not make is no person's own
//! process. So is a process of the manager in no unit.
//!
//! **A terminal's shell is the host.** The Console's host service starts
//! each shell as a unit of its own in the apps' slice, as GNOME Terminal
//! does, named [`TERMINAL_PREFIX`] and 32 hexadecimal digits: a program
//! started from a terminal runs in the person's own session and may do all
//! the person may (roadmap M22.3, the owner's Q-575). Its name is defined
//! here once, which the host service names its units by ([`is_terminal`]).
//!
//! **A group seen from another namespace is refused.** A process in a
//! control group namespace of its own -- systemd's
//! `ProtectControlGroups=private` -- sees the groups outside its own as
//! paths that climb (`/../../app.slice/...`): such a path is no place in
//! the manager's tree, and is refused rather than read as outside it,
//! which would make an app the host.

use std::os::fd::{AsFd, AsRawFd as _};
use std::path::Path;

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;

use crate::{Refusal, fdinfo};

/// The slice every app of the person's runs in (roadmap M22.3).
pub const APP_SLICE: &str = "app.slice";

/// What an app's unit's name begins with: `app-atomos-<id>@<n>.service`,
/// one instance of the app `<id>` (roadmap M22.3). The launcher names the
/// unit so, and every service that tells an app by it reads it here.
pub const APP_PREFIX: &str = "app-atomos-";

/// What the unit of a shell a terminal starts begins with; 32 lowercase
/// hexadecimal digits and `.service` follow ([`is_terminal`]).
pub const TERMINAL_PREFIX: &str = "app-atomos-console-shell-";

/// Whether `unit` is the unit of a shell a terminal started: [`TERMINAL_PREFIX`],
/// 32 lowercase hexadecimal digits and `.service`.
#[must_use]
pub fn is_terminal(unit: &str) -> bool {
    unit.strip_prefix(TERMINAL_PREFIX)
        .and_then(|rest| rest.strip_suffix(".service"))
        .is_some_and(|digits| {
            digits.len() == 32
                && digits
                    .bytes()
                    .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Why a control group's file says no group.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No line of the unified hierarchy.
    #[error("the process is in no group of the unified hierarchy")]
    NotUnified,
    /// A path that is not absolute, or has an empty component, `.` or
    /// `..`.
    #[error("{0:?} is no control group's path")]
    Path(String),
    /// A group of the person's manager that is no unit's: a slice, or the
    /// manager itself.
    #[error("{0:?} is a group of the manager that is no unit's")]
    NoUnit(String),
    /// A unit in the apps' slice that is no app's own, or an app's unit
    /// outside the apps' slice.
    #[error("{0} is in the apps' slice or named as an app's unit, and is no app's own unit there")]
    NoApp(String),
}

/// Where a process runs in a person's manager: the slices, outermost
/// first, and the unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// The slices the unit is in, as `["app.slice"]`; none for the
    /// manager's own units.
    pub slices: Vec<String>,
    /// The unit, as `app-atomos-org.gnome.Calculator@1.service`.
    pub unit: String,
}

impl Placement {
    /// The app whose own unit this is -- an `app-atomos-<id>@<n>.service`
    /// below [`APP_SLICE`], in slices of its own there or not --: its id;
    /// `None` for a terminal's shell ([`is_terminal`]) and for a unit
    /// outside the apps' slice that is named as no app's.
    ///
    /// # Errors
    ///
    /// [`Error::NoApp`] for every other unit in the apps' slice, and for an
    /// app's unit outside it: never the host (fail closed).
    pub fn app(&self) -> Result<Option<&str>, Error> {
        let in_apps = self.slices.first().is_some_and(|slice| slice == APP_SLICE);
        let named = self.unit.strip_prefix(APP_PREFIX);
        if is_terminal(&self.unit) || (!in_apps && named.is_none()) {
            return Ok(None);
        }
        named
            .filter(|_| in_apps)
            .and_then(|rest| rest.split_once('@'))
            .filter(|(id, instance)| {
                !id.is_empty()
                    && instance
                        .strip_suffix(".service")
                        .is_some_and(|number| !number.is_empty())
            })
            .map(|(id, _)| Some(id))
            .ok_or_else(|| {
                let mut path: Vec<&str> = self.slices.iter().map(String::as_str).collect();
                path.push(&self.unit);
                Error::NoApp(path.join("/"))
            })
    }
}

/// Reads a process's `cgroup` file, `text`, for user `uid`: where in that
/// user's manager the process runs, or `None` where it runs outside it.
///
/// # Errors
///
/// [`Error`] for a file that names no group of the unified hierarchy, no
/// path, or a group of the manager that is no unit's.
pub fn read(text: &str, uid: u32) -> Result<Option<Placement>, Error> {
    let path = text
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or(Error::NotUnified)?;
    let components: Vec<&str> = path
        .strip_prefix('/')
        .ok_or_else(|| Error::Path(path.to_owned()))?
        .split('/')
        .collect();
    if path != "/"
        && components
            .iter()
            .any(|component| component.is_empty() || *component == "." || *component == "..")
    {
        return Err(Error::Path(path.to_owned()));
    }
    let manager = [
        "user.slice".to_owned(),
        format!("user-{uid}.slice"),
        format!("user@{uid}.service"),
    ];
    let Some(below) = components.strip_prefix(&manager.each_ref().map(String::as_str)[..]) else {
        return Ok(None);
    };
    let slices: Vec<String> = below
        .iter()
        // A unit's type is its suffix, as systemd compares it: exactly.
        .take_while(|component| {
            component
                .rsplit_once('.')
                .is_some_and(|(_, kind)| kind == "slice")
        })
        .map(|slice| (*slice).to_owned())
        .collect();
    let unit = below
        .get(slices.len())
        .ok_or_else(|| Error::NoUnit(path.to_owned()))?;
    Ok(Some(Placement {
        slices,
        unit: (*unit).to_owned(),
    }))
}

/// Where the process `pidfd` names runs in user `uid`'s manager, its
/// files read under `processes` (`/proc` on a machine): `None` where it
/// runs outside it. The process must be still there once its group is
/// read -- a pidfd is readable once its process ended -- or what was read
/// may be another's that took its number.
///
/// # Errors
///
/// [`Refusal::Unnamed`] for a descriptor that is no pidfd, [`Refusal::Gone`]
/// for a process that ended, [`Refusal::Unplaced`] for a group file that
/// does not read, and what reading it or the kernel failed with.
pub fn placed(pidfd: &impl AsFd, uid: u32, processes: &Path) -> Result<Option<Placement>, Refusal> {
    let information = Path::new("/proc/self/fdinfo").join(pidfd.as_fd().as_raw_fd().to_string());
    let pid = fdinfo::read(&crate::read(&information)?).map_err(Refusal::Unnamed)?;
    let text = crate::read(&processes.join(pid.to_string()).join("cgroup"))?;
    let placement = read(&text, uid).map_err(Refusal::Unplaced)?;
    let mut watched = [PollFd::new(pidfd, PollFlags::IN)];
    let nought = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    atomos_syscall::event::poll(&mut watched, Some(&nought)).map_err(crate::untold)?;
    if watched[0].revents().is_empty() {
        Ok(placement)
    } else {
        Err(Refusal::Gone)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Placement, TERMINAL_PREFIX, is_terminal, read};

    #[test]
    fn a_unit_of_the_person_s_manager_is_read_with_its_slices() {
        let text = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-atomos-org.x@2.service\n";
        assert_eq!(
            read(text, 1000),
            Ok(Some(Placement {
                slices: vec!["app.slice".to_owned()],
                unit: "app-atomos-org.x@2.service".to_owned(),
            }))
        );
        let delegated = "1:name=systemd:/x\n0::/user.slice/user-7.slice/user@7.service/session.slice/a.service/inner\n";
        assert_eq!(
            read(delegated, 7),
            Ok(Some(Placement {
                slices: vec!["session.slice".to_owned()],
                unit: "a.service".to_owned(),
            }))
        );
        let manager = "0::/user.slice/user-7.slice/user@7.service/init.scope\n";
        assert_eq!(
            read(manager, 7).map(|placement| placement.map(|placement| placement.slices.len())),
            Ok(Some(0))
        );
    }

    #[test]
    fn a_process_outside_the_person_s_manager_has_no_unit_there() {
        for text in [
            "0::/system.slice/dbus.service\n",
            "0::/user.slice/user-1000.slice/session-2.scope\n",
            "0::/user.slice/user-1000.slice/user@1001.service/app.slice\n",
            "0::/\n",
        ] {
            assert_eq!(read(text, 1000), Ok(None), "{text}");
        }
        // Another person's manager is not this one's.
        let other = "0::/user.slice/user-1001.slice/user@1001.service/app.slice/a.service\n";
        assert_eq!(read(other, 1000), Ok(None));
    }

    /// A placement in `slices`, of `unit`.
    fn placed(slices: &[&str], unit: &str) -> Placement {
        Placement {
            slices: slices.iter().map(|slice| (*slice).to_owned()).collect(),
            unit: unit.to_owned(),
        }
    }

    #[test]
    fn an_app_s_own_unit_in_the_apps_slice_names_the_app() {
        assert_eq!(
            placed(&["app.slice"], "app-atomos-org.gnome.Calculator@1.service").app(),
            Ok(Some("org.gnome.Calculator"))
        );
        // A template's instance with no `Slice=`, in the slice systemd
        // makes for its prefix, below the apps' slice: still the app.
        assert_eq!(
            placed(
                &["app.slice", "app-app\\x2datomos\\x2dorg.x.slice"],
                "app-atomos-org.x@2.service"
            )
            .app(),
            Ok(Some("org.x"))
        );
    }

    #[test]
    fn a_terminal_s_shell_is_the_host_and_nothing_like_it_is() {
        let shell = format!("{TERMINAL_PREFIX}{}.service", "0a".repeat(16));
        assert!(is_terminal(&shell));
        assert_eq!(placed(&["app.slice"], &shell).app(), Ok(None));
        for unlike in [
            format!("{TERMINAL_PREFIX}{}.service", "0A".repeat(16)),
            format!("{TERMINAL_PREFIX}{}.service", "0a".repeat(15)),
            format!("{TERMINAL_PREFIX}{}.scope", "0a".repeat(16)),
            format!("{TERMINAL_PREFIX}{}g.service", "0a".repeat(15)),
            "app-atomos-console-shell-.service".to_owned(),
        ] {
            assert!(!is_terminal(&unlike), "{unlike}");
            assert!(
                matches!(placed(&["app.slice"], &unlike).app(), Err(Error::NoApp(_))),
                "{unlike}"
            );
        }
    }

    #[test]
    fn a_unit_outside_the_apps_slice_named_as_no_app_s_is_no_app() {
        for placement in [
            placed(&["session.slice"], "org.gnome.Terminal.service"),
            placed(&[], "init.scope"),
            placed(&["background.slice", "app.slice"], "a.service"),
        ] {
            assert_eq!(placement.app(), Ok(None), "{placement:?}");
        }
    }

    #[test]
    fn every_other_unit_in_the_apps_slice_or_named_as_an_app_s_is_refused() {
        for (placement, said) in [
            (
                placed(&["app.slice"], "app-gnome-org.x-12.scope"),
                "app.slice/app-gnome-org.x-12.scope",
            ),
            (
                placed(&["app.slice", "app-org.x.slice"], "run-u7.scope"),
                "app.slice/app-org.x.slice/run-u7.scope",
            ),
            (
                placed(&["app.slice"], "app-atomos-org.x.service"),
                "app.slice/app-atomos-org.x.service",
            ),
            (
                placed(&["app.slice"], "app-atomos-@1.service"),
                "app.slice/app-atomos-@1.service",
            ),
            (
                placed(&["app.slice"], "app-atomos-org.x@.service"),
                "app.slice/app-atomos-org.x@.service",
            ),
            (
                placed(&["app.slice"], "app-atomos-org.x@1.scope"),
                "app.slice/app-atomos-org.x@1.scope",
            ),
            (
                placed(&["session.slice"], "app-atomos-org.x@1.service"),
                "session.slice/app-atomos-org.x@1.service",
            ),
            (
                placed(&[], "app-atomos-org.x@1.service"),
                "app-atomos-org.x@1.service",
            ),
        ] {
            assert_eq!(
                placement.app(),
                Err(Error::NoApp(said.to_owned())),
                "{placement:?}"
            );
        }
        assert_eq!(
            Error::NoApp("app.slice/a.scope".to_owned()).to_string(),
            "app.slice/a.scope is in the apps' slice or named as an app's unit, and is no app's own unit there"
        );
    }

    #[test]
    fn a_group_of_the_manager_that_is_no_unit_s_is_refused() {
        for path in [
            "/user.slice/user-1000.slice/user@1000.service",
            "/user.slice/user-1000.slice/user@1000.service/app.slice",
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-app\\x2datomos\\x2dorg.x.slice",
        ] {
            assert_eq!(
                read(&format!("0::{path}\n"), 1000),
                Err(Error::NoUnit(path.to_owned()))
            );
        }
    }

    #[test]
    fn a_file_that_names_no_unified_group_is_refused() {
        assert_eq!(read("1:cpu:/x\n", 1000), Err(Error::NotUnified));
        assert_eq!(read("", 1000), Err(Error::NotUnified));
        assert_eq!(
            read("0::relative\n", 1000),
            Err(Error::Path("relative".to_owned()))
        );
        assert_eq!(
            read("0::/a//b\n", 1000),
            Err(Error::Path("/a//b".to_owned()))
        );
        // A group outside the reader's namespace, as one inside sees it.
        let climbing = "/../../app.slice/app-atomos-org.x@1.service";
        assert_eq!(
            read(&format!("0::{climbing}\n"), 1000),
            Err(Error::Path(climbing.to_owned()))
        );
        assert_eq!(
            read("0::/user.slice/./x.service\n", 1000),
            Err(Error::Path("/user.slice/./x.service".to_owned()))
        );
    }

    proptest! {
        #[test]
        fn a_unit_below_its_slices_is_placed_in_them(
            uid in any::<u32>(),
            slices in proptest::collection::vec("[a-z-]{1,8}\\.slice", 0..4),
            unit in "[a-z@-]{1,12}\\.(service|scope)",
            below in proptest::collection::vec("[a-z]{1,8}", 0..2),
        ) {
            let mut path = vec!["user.slice".to_owned(), format!("user-{uid}.slice"), format!("user@{uid}.service")];
            path.extend(slices.iter().cloned());
            path.push(unit.clone());
            path.extend(below);
            let text = format!("0::/{}\n", path.join("/"));
            prop_assert_eq!(read(&text, uid), Ok(Some(Placement { slices, unit })));
        }

        #[test]
        fn a_unit_in_the_apps_slice_is_its_app_or_refused_never_the_host(
            slices in proptest::collection::vec("[a-z-]{1,8}\\.slice", 0..3),
            unit in "(app-atomos-)?[a-z.@-]{0,12}\\.(service|scope)",
        ) {
            let mut placement = placed(&["app.slice"], &unit);
            placement.slices.extend(slices);
            match placement.app() {
                Ok(Some(id)) => {
                    let own = format!("app-atomos-{id}@");
                    prop_assert!(unit.starts_with(&own), "{} is not {}", unit, own);
                }
                Ok(None) => prop_assert!(false, "{placement:?} read as the host"),
                Err(error) => prop_assert!(matches!(error, Error::NoApp(_))),
            }
        }

        #[test]
        fn arbitrary_text_reads_or_is_refused_never_a_panic(text in "\\PC{0,200}", uid in any::<u32>()) {
            if let Ok(Some(placement)) = read(&text, uid) {
                prop_assert!(placement.slices.iter().all(|slice| slice.rsplit_once('.').is_some_and(|(_, kind)| kind == "slice")));
            }
        }
    }
}
