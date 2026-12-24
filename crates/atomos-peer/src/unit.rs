// SPDX-License-Identifier: Apache-2.0

//! The unit a process runs in: read from the process's control group
//! (`/proc/<pid>/cgroup`, [`group`], the one reader of that file), the
//! process named by a pidfd and still there once read. In a person's own
//! service manager ([`placed`]) -- how a service of the person's own tells
//! which app asks it (decision 0227), where a system service, which sees
//! no other user's `/proc`, asks the unit's group instead
//! ([`crate::Caller::judged`]); in the system's manager ([`system`]) -- how
//! the keyring, which runs as root, tells which system unit asks it, and
//! the system unit that holds it ([`holder`]) -- how the test daemon counts
//! the machine's processes to their units; and a logind session's scope
//! ([`Group::session`]) -- how the polkit agent places a request's subject.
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
//! unit, `app-<id>.service` directly in [`APP_SLICE`]: the one unit the
//! image installs per app, which the session and D-Bus activation start
//! it by (decision 0239), named by the app's desktop file ID without
//! `.desktop`, which is a D-Bus well-known name ([`names_a_bus`]). Anything
//! else in the apps' slice -- a scope, a template's instance, a name that
//! is no well-known name, an app's unit in a slice of its own -- and an
//! app's unit anywhere else is refused, never read as the host: a
//! placement not of the form the image makes is no person's own process.
//! So is a process of the manager in no unit. The form alone is read: a
//! unit of the person's own named so, which another launcher could make
//! too, is the app it names -- which restricts, and grants nothing.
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

use std::os::fd::AsFd;
use std::path::Path;

use crate::Refusal;

/// The slice every app of the person's runs in (roadmap M22.3).
pub const APP_SLICE: &str = "app.slice";

/// What an app's unit's name begins with: `app-<id>.service`, the one
/// unit of the app `<id>` (decision 0239). The image names the unit so,
/// and every service that tells an app by it reads it here.
pub const APP_PREFIX: &str = "app-";

/// What an app's unit's name ends with ([`APP_PREFIX`]).
pub const APP_SUFFIX: &str = ".service";

/// What the unit of a shell a terminal starts begins with; 32 lowercase
/// hexadecimal digits and `.service` follow ([`is_terminal`]).
pub const TERMINAL_PREFIX: &str = "app-atomos-console-shell-";

/// Whether `id` names a bus, as the desktop file ID of an app's unit does
/// (decision 0239): a D-Bus well-known name -- two elements or more,
/// separated by `.`, each of ASCII letters, digits, `_` and `-` and none
/// beginning with a digit, 255 bytes at most (the D-Bus Specification,
/// "Valid Names").
#[must_use]
pub fn names_a_bus(id: &str) -> bool {
    id.len() <= 255
        && id.split('.').count() >= 2
        && id.split('.').all(|element| {
            element
                .bytes()
                .next()
                .is_some_and(|first| !first.is_ascii_digit())
                && element
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        })
}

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

/// Where a process runs in a service manager -- a person's own or the
/// system's: the slices, outermost first, and the unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// The slices the unit is in, as `["app.slice"]`; none for the
    /// manager's own units, as `init.scope`.
    pub slices: Vec<String>,
    /// The unit, as `app-org.gnome.Calculator.service`.
    pub unit: String,
}

impl Placement {
    /// The app whose own unit this is -- an `app-<id>.service` directly in
    /// [`APP_SLICE`] --: its id; `None` for a terminal's shell
    /// ([`is_terminal`]) and for a unit outside the apps' slice that is
    /// named as no app's.
    ///
    /// # Errors
    ///
    /// [`Error::NoApp`] for every other unit in the apps' slice, and for an
    /// app's unit outside it: never the host (fail closed).
    pub fn app(&self) -> Result<Option<&str>, Error> {
        let in_apps = self.slices.first().is_some_and(|slice| slice == APP_SLICE);
        let named = self
            .unit
            .strip_prefix(APP_PREFIX)
            .and_then(|rest| rest.strip_suffix(APP_SUFFIX))
            .filter(|id| names_a_bus(id));
        if is_terminal(&self.unit) || (!in_apps && named.is_none()) {
            return Ok(None);
        }
        named
            .filter(|_| self.slices == [APP_SLICE])
            .map(Some)
            .ok_or_else(|| {
                let mut path: Vec<&str> = self.slices.iter().map(String::as_str).collect();
                path.push(&self.unit);
                Error::NoApp(path.join("/"))
            })
    }
}

/// Who a caller of a person's service is, by where its process runs
/// ([`Placement::app`]): the one reading every service of the person's
/// tells an app by (decision 0227) -- the portal, the document store.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Principal {
    /// A process of the person's outside every app's unit: unconfined.
    Host,
    /// The app of this id, in its own unit.
    App(String),
}

impl Principal {
    /// The principal a process placed so is; a process in no unit of the
    /// person's manager -- `None` -- is the host.
    ///
    /// # Errors
    ///
    /// [`Error::NoApp`] for a placement in the apps' slice that is no app's
    /// own unit, or an app's unit outside it ([`Placement::app`]).
    pub fn of(placement: Option<&Placement>) -> Result<Self, Error> {
        let id = placement.map(Placement::app).transpose()?.flatten();
        Ok(id.map_or(Self::Host, |id| Self::App(id.to_owned())))
    }
}

impl std::fmt::Display for Principal {
    /// `the host`, or `app <id>`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Host => formatter.write_str("the host"),
            Self::App(id) => write!(formatter, "app {id}"),
        }
    }
}

/// A process's control group in the unified hierarchy, as its `cgroup`
/// file names it ([`group`]): an absolute path whose every component names
/// a group -- the one reader of that file every service places a process
/// by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group<'a> {
    /// The path, as the file says it.
    path: &'a str,
    /// Its components, outermost first; none for the root.
    components: Vec<&'a str>,
}

/// The group a process's `cgroup` file, `text`, names in the unified
/// hierarchy: the path of its `0::` line.
///
/// # Errors
///
/// [`Error::NotUnified`] where no line is the unified hierarchy's, and
/// [`Error::Path`] for a path that is not absolute or has an empty
/// component, `.` or `..` -- a group seen from another namespace among
/// them.
pub fn group(text: &str) -> Result<Group<'_>, Error> {
    let path = text
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or(Error::NotUnified)?;
    let below = path
        .strip_prefix('/')
        .ok_or_else(|| Error::Path(path.to_owned()))?;
    let components: Vec<&str> = if below.is_empty() {
        Vec::new()
    } else {
        below.split('/').collect()
    };
    if components
        .iter()
        .any(|component| component.is_empty() || *component == "." || *component == "..")
    {
        return Err(Error::Path(path.to_owned()));
    }
    Ok(Group { path, components })
}

/// Whether `component`, a group's name, is a slice's: a unit's type is its
/// suffix, as systemd compares it -- exactly.
fn is_slice(component: &str) -> bool {
    component
        .rsplit_once('.')
        .is_some_and(|(_, kind)| kind == "slice")
}

/// The unit `components` -- a path's, from a manager's root -- place a
/// process in: the slices they begin with, then the first component that
/// is none, the groups after it being the unit's own; `None` where every
/// component is a slice.
fn unit_below(components: &[&str]) -> Option<Placement> {
    let slices: Vec<String> = components
        .iter()
        .take_while(|component| is_slice(component))
        .map(|slice| (*slice).to_owned())
        .collect();
    let unit = components.get(slices.len())?;
    Some(Placement {
        slices,
        unit: (*unit).to_owned(),
    })
}

impl<'a> Group<'a> {
    /// The path, as the file says it.
    #[must_use]
    pub fn path(&self) -> &'a str {
        self.path
    }

    /// The unit of the system's service manager whose own group this is:
    /// the slices from the root, then the unit, and nothing below it.
    /// `None` for the root and a slice, which hold no process of a unit,
    /// and for a group below a unit -- one a unit that delegates made, a
    /// person's manager's among them --: what runs there is that unit's
    /// own business, never the unit itself to whoever judges a system
    /// unit's caller (fail closed).
    #[must_use]
    pub fn system(&self) -> Option<Placement> {
        self.holder()
            .filter(|placement| placement.slices.len() + 1 == self.components.len())
    }

    /// The unit of the system's service manager that holds the group: the
    /// slices from the root, then the unit, whether the group is the
    /// unit's own or one below it that the unit made. `None` for the root
    /// and a slice. What a process is counted to -- a person's process to
    /// their manager, `user@<uid>.service`, whatever its own unit is
    /// called --, never what it is granted as ([`Group::system`]).
    #[must_use]
    pub fn holder(&self) -> Option<Placement> {
        unit_below(&self.components)
    }

    /// The ID of the logind session of user `uid`'s whose scope the group
    /// is: `session-<id>.scope` in `user-<uid>.slice` of `user.slice`,
    /// as `sd_pid_get_session(3)` finds it. A session's scope delegates
    /// nothing, so a group below one is none of it.
    #[must_use]
    pub fn session(&self, uid: u32) -> Option<&'a str> {
        match self.components.as_slice() {
            ["user.slice", person, scope] if *person == format!("user-{uid}.slice") => scope
                .strip_prefix("session-")
                .and_then(|rest| rest.strip_suffix(".scope"))
                .filter(|id| !id.is_empty()),
            _ => None,
        }
    }

    /// Where in user `uid`'s own service manager the group is: `None`
    /// where it is outside it.
    ///
    /// # Errors
    ///
    /// [`Error::NoUnit`] for a group of the manager that is no unit's: a
    /// slice, or the manager itself.
    pub fn manager(&self, uid: u32) -> Result<Option<Placement>, Error> {
        let manager = [
            "user.slice".to_owned(),
            format!("user-{uid}.slice"),
            format!("user@{uid}.service"),
        ];
        let Some(below) = self
            .components
            .strip_prefix(&manager.each_ref().map(String::as_str)[..])
        else {
            return Ok(None);
        };
        unit_below(below)
            .map(Some)
            .ok_or_else(|| Error::NoUnit(self.path.to_owned()))
    }
}

/// Reads a process's `cgroup` file, `text`, for user `uid`: where in that
/// user's manager the process runs ([`Group::manager`]), or `None` where it
/// runs outside it.
///
/// # Errors
///
/// [`Error`] for a file that names no group of the unified hierarchy, no
/// path, or a group of the manager that is no unit's.
pub fn read(text: &str, uid: u32) -> Result<Option<Placement>, Error> {
    group(text)?.manager(uid)
}

/// Where the process `pidfd` names runs in user `uid`'s manager, its
/// files read under `processes` (`/proc` on a machine): `None` where it
/// runs outside it. The process must be still there once its group is
/// read: a process that ended, whose number another may have taken by
/// then, was never what was read.
///
/// # Errors
///
/// [`Refusal::Unnamed`] for a descriptor that is no pidfd,
/// [`Refusal::Unreadable`] where its group cannot be read,
/// [`Refusal::Unplaced`] where that does not read, [`Refusal::Gone`] where
/// the process ended while it was read.
pub fn placed(pidfd: &impl AsFd, uid: u32, processes: &Path) -> Result<Option<Placement>, Refusal> {
    grouped(pidfd, processes, |group| {
        group.manager(uid).map_err(Refusal::Unplaced)
    })
}

/// The unit of the system's service manager the process `pidfd` names
/// runs in ([`Group::system`]), its files read under `processes` (`/proc`
/// on a machine): `None` where its group is no unit's own. The process must
/// be still there once its group is read, as for [`placed`].
///
/// # Errors
///
/// As [`placed`]'s.
pub fn system(pidfd: &impl AsFd, processes: &Path) -> Result<Option<Placement>, Refusal> {
    grouped(pidfd, processes, |group| Ok(group.system()))
}

/// The unit of the system's service manager that holds the process
/// `pidfd` names ([`Group::holder`]), its files read under `processes`:
/// `None` where a slice or the root holds it. The process must be still
/// there once its group is read, as for [`placed`].
///
/// # Errors
///
/// As [`placed`]'s.
pub fn holder(pidfd: &impl AsFd, processes: &Path) -> Result<Option<Placement>, Refusal> {
    grouped(pidfd, processes, |group| Ok(group.holder()))
}

/// What `reading` says of the group of the process `pidfd` names, its
/// files read under `processes`, the process still there once it is said:
/// how a service that tells its callers by more than one place reads them
/// -- a session's scope ([`Group::session`]) and the person's manager
/// ([`Group::manager`]), say.
///
/// # Errors
///
/// As [`placed`]'s, and what `reading` says.
pub fn grouped<T>(
    pidfd: &impl AsFd,
    processes: &Path,
    reading: impl FnOnce(&Group<'_>) -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    crate::alive(pidfd, |pid| of_process(processes, pid, reading)).map(|(_, read)| read)
}

/// What `reading` says of the group of process `pid`, its `cgroup` file
/// read under `processes` -- by a number the caller holds a pidfd of, and
/// asks the pidfd about after ([`crate::alive`]).
pub(crate) fn of_process<T>(
    processes: &Path,
    pid: u32,
    reading: impl FnOnce(&Group<'_>) -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    let text = crate::read(&processes.join(pid.to_string()).join("cgroup"))?;
    reading(&group(&text).map_err(Refusal::Unplaced)?)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        APP_SLICE, Error, Placement, Principal, TERMINAL_PREFIX, group, is_terminal, names_a_bus,
        read,
    };

    /// A placement in `slices`, of `unit`.
    fn placed_in(slices: &[&str], unit: &str) -> Placement {
        Placement {
            slices: slices.iter().map(|slice| (*slice).to_owned()).collect(),
            unit: unit.to_owned(),
        }
    }

    #[test]
    fn an_app_s_own_unit_in_the_apps_slice_is_the_app_as_principal() {
        assert_eq!(
            Principal::of(Some(&placed_in(
                &["app.slice"],
                "app-org.gnome.Calculator.service"
            ))),
            Ok(Principal::App("org.gnome.Calculator".to_owned()))
        );
        assert_eq!(Principal::App("org.x".to_owned()).to_string(), "app org.x");
    }

    #[test]
    fn a_process_outside_the_apps_slice_and_no_app_s_unit_is_the_host_as_principal() {
        let session = placed_in(&["session.slice"], "org.gnome.Terminal.service");
        assert_eq!(Principal::of(Some(&session)), Ok(Principal::Host));
        // A terminal's shell, in the apps' slice: the host (Q-575).
        let shell = format!("{TERMINAL_PREFIX}{}.service", "7f".repeat(16));
        assert_eq!(
            Principal::of(Some(&placed_in(&["app.slice"], &shell))),
            Ok(Principal::Host)
        );
        assert_eq!(Principal::of(None), Ok(Principal::Host));
        assert_eq!(Principal::Host.to_string(), "the host");
    }

    #[test]
    fn a_process_where_apps_run_as_no_app_is_no_principal_never_the_host() {
        for placement in [
            placed_in(&["app.slice"], "app-gnome-org.x-12.scope"),
            placed_in(&["app.slice", "app-org.x.slice"], "run-u7.scope"),
            placed_in(&["app.slice"], "app-org.x@1.service"),
            placed_in(&["session.slice"], "app-org.x.service"),
        ] {
            assert!(
                matches!(Principal::of(Some(&placement)), Err(Error::NoApp(_))),
                "{placement:?}"
            );
        }
    }

    #[test]
    fn a_unit_of_the_person_s_manager_is_read_with_its_slices() {
        let text = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.x.service\n";
        assert_eq!(
            read(text, 1000),
            Ok(Some(Placement {
                slices: vec!["app.slice".to_owned()],
                unit: "app-org.x.service".to_owned(),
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
            placed(&["app.slice"], "app-org.gnome.Calculator.service").app(),
            Ok(Some("org.gnome.Calculator"))
        );
        assert_eq!(
            placed(&["app.slice"], "app-org.example.Sound-Recorder.service").app(),
            Ok(Some("org.example.Sound-Recorder"))
        );
    }

    #[test]
    fn an_app_s_id_is_a_well_known_name() {
        for id in ["org.x", "de.ts13.atomos.Text-Editor", "org._x.y_2"] {
            assert!(names_a_bus(id), "{id}");
        }
        let longest = format!("o.{}", "x".repeat(253));
        assert!(names_a_bus(&longest));
        let longer = format!("{longest}x");
        for id in [
            "",
            "x",
            ".x",
            "org.",
            "org..x",
            "org.1x",
            "org.x@1",
            "org\\x2dx.y",
            "org.x y",
            longer.as_str(),
        ] {
            assert!(!names_a_bus(id), "{id}");
        }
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
                placed(&["app.slice"], "app-org.x@1.service"),
                "app.slice/app-org.x@1.service",
            ),
            (
                placed(&["app.slice"], "app-org.x@.service"),
                "app.slice/app-org.x@.service",
            ),
            (
                placed(&["app.slice"], "app-.service"),
                "app.slice/app-.service",
            ),
            (
                placed(&["app.slice"], "app-x.service"),
                "app.slice/app-x.service",
            ),
            (
                placed(&["app.slice"], "app-..service"),
                "app.slice/app-..service",
            ),
            (
                placed(&["app.slice"], "app-org..x.service"),
                "app.slice/app-org..x.service",
            ),
            (
                placed(&["app.slice"], "app-org.1x.service"),
                "app.slice/app-org.1x.service",
            ),
            (
                placed(&["app.slice"], "app-org\\x2dx.y.service"),
                "app.slice/app-org\\x2dx.y.service",
            ),
            (
                placed(&["app.slice"], "app-org.x.scope"),
                "app.slice/app-org.x.scope",
            ),
            (
                placed(&["app.slice", "app-org.x.slice"], "app-org.x.service"),
                "app.slice/app-org.x.slice/app-org.x.service",
            ),
            (
                placed(&["session.slice"], "app-org.x.service"),
                "session.slice/app-org.x.service",
            ),
            (placed(&[], "app-org.x.service"), "app-org.x.service"),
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
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.x.slice",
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
        let climbing = "/../../app.slice/app-org.x.service";
        assert_eq!(
            read(&format!("0::{climbing}\n"), 1000),
            Err(Error::Path(climbing.to_owned()))
        );
        assert_eq!(
            read("0::/user.slice/./x.service\n", 1000),
            Err(Error::Path("/user.slice/./x.service".to_owned()))
        );
    }

    // Requirement: a group names the path it was read from, the one a
    // placement is checked against (the fuzz target `check_polkit_request`,
    // decision 0216 amended 2026-12-22). Technique: equivalence classes -- the root, a nested group, the
    // unified line after a legacy one; oracle: the path of the `0::` line,
    // byte for byte.
    #[test]
    fn a_group_keeps_its_path_as_the_file_says_it() {
        for (text, path) in [
            ("0::/\n", "/"),
            (
                "0::/system.slice/ssh.service\n",
                "/system.slice/ssh.service",
            ),
            ("1:cpu:/x\n0::/init.scope\n", "/init.scope"),
        ] {
            assert_eq!(group(text).expect("a group").path(), path, "{text}");
        }
    }

    // Requirement: the keyring gives a system unit's secret to that unit
    // alone (Q-128, decision 0216 amended 2026-12-22). Technique:
    // equivalence classes of systemd's group layout (systemd.unit(5),
    // "Slice=", "Delegate="); oracle: the unit whose own group systemd
    // made at the path, and none for a group a delegated unit made.
    #[test]
    fn a_group_is_the_system_s_unit_below_its_slices_and_a_delegated_group_is_none() {
        for (text, expected) in [
            (
                "0::/system.slice/ssh.service\n",
                Some(placed(&["system.slice"], "ssh.service")),
            ),
            (
                "0::/system.slice/system-getty.slice/getty@tty1.service\n",
                Some(placed(
                    &["system.slice", "system-getty.slice"],
                    "getty@tty1.service",
                )),
            ),
            // A unit that delegates: the groups it makes are its own, and
            // none of them the unit.
            ("0::/system.slice/atomos-node.service/payload/inner\n", None),
            ("0::/system.slice/atomos-node.service/payload\n", None),
            // systemd itself, at the root.
            ("0::/init.scope\n", Some(placed(&[], "init.scope"))),
            // A person's session and a person's manager are system units;
            // a unit of the person's manager is none of the system's, never
            // a system unit of the same name.
            (
                "0::/user.slice/user-1000.slice/session-3.scope\n",
                Some(placed(
                    &["user.slice", "user-1000.slice"],
                    "session-3.scope",
                )),
            ),
            (
                "0::/user.slice/user-1000.slice/user@1000.service\n",
                Some(placed(
                    &["user.slice", "user-1000.slice"],
                    "user@1000.service",
                )),
            ),
            (
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/ssh.service\n",
                None,
            ),
            // The version 1 hierarchy beside it is passed over.
            (
                "1:name=systemd:/x.service\n0::/system.slice/a.service\n",
                Some(placed(&["system.slice"], "a.service")),
            ),
            // The root and a slice hold no unit's process.
            ("0::/\n", None),
            ("0::/system.slice\n", None),
            ("0::/user.slice/user-1000.slice\n", None),
        ] {
            assert_eq!(group(text).expect("a group").system(), expected, "{text}");
        }
    }

    // Requirement: the polkit agent places a request's subject in a session
    // as sd_pid_get_session(3) does (decision 0244). Technique: boundary
    // values of the session scope's path; oracle: logind's layout
    // (systemd-logind(8): session-<id>.scope in user-<uid>.slice).
    #[test]
    fn a_session_is_its_person_s_scope_and_nothing_below_or_beside_it() {
        for (path, uid, expected) in [
            (
                "/user.slice/user-1000.slice/session-3.scope",
                1000,
                Some("3"),
            ),
            (
                "/user.slice/user-1000.slice/session-c1.scope",
                1000,
                Some("c1"),
            ),
            ("/user.slice/user-1000.slice/session-3.scope", 1001, None),
            ("/user.slice/user-10000.slice/session-3.scope", 1000, None),
            ("/user.slice/user-1000.slice/session-.scope", 1000, None),
            ("/user.slice/user-1000.slice/session-3.service", 1000, None),
            (
                "/user.slice/user-1000.slice/session-3.scope/beneath",
                1000,
                None,
            ),
            ("/user.slice/user-1000.slice/other.scope", 1000, None),
            ("/user.slice/user-1000.slice/user@1000.service", 1000, None),
            ("/system.slice/user-1000.slice/session-3.scope", 1000, None),
            ("/user.slice/session-3.scope", 1000, None),
            ("/", 1000, None),
        ] {
            let text = format!("0::{path}\n");
            assert_eq!(
                group(&text).expect("a group").session(uid),
                expected,
                "{path} {uid}"
            );
        }
    }

    // Requirement: the manager's own groups that are no unit's are refused,
    // and a person's groups outside the manager are not the manager's.
    // Technique: equivalence classes; oracle: systemd's user manager layout
    // (user@.service(5)).
    #[test]
    fn a_group_outside_the_person_s_manager_is_not_the_manager_s() {
        for path in [
            "/user.slice/user-1000.slice/session-3.scope",
            "/user.slice/user-1000.slice",
            "/system.slice/user@1000.service/app.slice/a.service",
            "/",
        ] {
            let text = format!("0::{path}\n");
            assert_eq!(
                group(&text).expect("a group").manager(1000),
                Ok(None),
                "{path}"
            );
        }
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
            unit in "(app-)?[a-z.@-]{0,12}\\.(service|scope)",
        ) {
            let mut placement = placed(&["app.slice"], &unit);
            placement.slices.extend(slices);
            match placement.app() {
                Ok(Some(id)) => {
                    let own = format!("app-{id}.service");
                    prop_assert_eq!(&unit, &own);
                    prop_assert_eq!(placement.slices, vec![APP_SLICE.to_owned()]);
                }
                Ok(None) => prop_assert!(false, "{placement:?} read as the host"),
                Err(error) => prop_assert!(matches!(error, Error::NoApp(_))),
            }
        }

        // Invariant: a group's system unit is its last component, after
        // only slices, and never itself a slice; a session's ID is the
        // scope's, of the person asked about.
        #[test]
        fn a_group_read_places_within_its_own_path(text in "(0::)?/?[a-z0-9@./-]{0,60}(\n[^\n]{0,20})?", uid in 0_u32..3) {
            if let Ok(read) = group(&text) {
                prop_assert!(read.path().starts_with('/'));
                if let Some(placement) = read.system() {
                    let mut path = placement.slices.clone();
                    path.push(placement.unit.clone());
                    prop_assert_eq!(read.path(), format!("/{}", path.join("/")));
                    prop_assert!(!super::is_slice(&placement.unit));
                    prop_assert!(placement.slices.iter().all(|slice| super::is_slice(slice)));
                }
                if let Some(id) = read.session(uid) {
                    prop_assert_eq!(read.path(), format!("/user.slice/user-{uid}.slice/session-{id}.scope"));
                }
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
