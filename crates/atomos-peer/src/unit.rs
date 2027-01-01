// SPDX-License-Identifier: Apache-2.0

//! The unit a process runs in: read from the process's control group
//! (`/proc/<pid>/cgroup`, [`group`], the one reader of that file), the
//! process named by a pidfd and still there once read. In a person's own
//! service manager ([`placed`]) -- how a service of the person's own tells
//! which app asks it (decision 0227), where a system service, which sees
//! no other user's `/proc`, asks the unit's group instead
//! ([`crate::Caller::admitted`]); in the system's manager ([`system`]) -- how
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
//! **An app's unit is named by systemd's convention.** An app's ID, the
//! name of its own unit and the app a unit's name names are
//! `atomos-app-id`'s ([`AppId`], [`app_unit`], [`app_named`]): systemd's
//! "XDG Unit Naming Convention for Apps", written and read back by a leaf
//! on nothing, which a reader of an app's profile links without this crate.
//! One function here maps the unit a session's D-Bus service file names to
//! the person's instance of it, the unit the person's bus activates the
//! name by ([`person_instance`]: `dconf.service` gives
//! `dconf@<uid>.service`), named by the same writer of an instance as an
//! app's (`atomos_app_id::instance`).
//!
//! **It fails closed.** A process is an app's only in a unit of that
//! app's, named so, directly in [`APP_SLICE`], whose app ID is the app's
//! desktop file ID without `.desktop`, a D-Bus well-known name
//! ([`AppId`], decision 0239): the image's own unit, an instance or a
//! scope of the app's -- a launcher's, or one the app makes for itself,
//! as Chromium does where a person's manager answers on the bus. Anything
//! else in the apps' slice -- a unit named as no app's, an app ID that is
//! no well-known name, an app's unit in a slice of its own -- and an app's
//! unit anywhere else is refused, never read as the host: a placement not
//! of the form apps run in is no person's own process. So is a process of
//! the manager in no unit. The name alone is read: a unit of the person's
//! own named so is the app it names, and is held to what the app may. What
//! the person granted the app for good follows no name: a transient unit
//! -- `systemd-run --user --scope --unit=app-org.example.Maps-1` -- or one
//! read from a file the person wrote is the app asked "only this time"
//! (decision 0274), which the one judgement of a unit the image installed
//! tells (`atomos_systemd_client::unit::Unit::installed`).
//!
//! **Only the app's own unit is claimed, by type.** [`Placement::app`] is
//! the app asked only this time: what a service holds a process to, or
//! asks the person about and remembers nothing of. What grants an app
//! something starts from a [`Claim`], which only [`Placement::claim`]
//! makes, and only for the app's own unit, the one the image installs
//! ([`app_unit`]): a scope, an instance or a launcher's unit bearing the
//! app's name is refused there. A claim reads the unit's name alone, which
//! a unit file or a drop-in the person writes under it bears too, so it
//! proves nothing by itself: the grant takes the proof the one judgement
//! of a unit the image installed makes of it, where the manager's
//! description of the unit agrees
//! (`atomos_systemd_client::unit::Unit::granted`, decision 0216 amended
//! 2026-12-27). This crate asks no manager and links no client of one
//! (decision 0216, point 3).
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

use atomos_app_id::{AppId, UNIT_NAME, app_named, app_unit, escaped, instance, instance_stem};

use crate::Refusal;

/// The slice every app of the person's runs in (roadmap M22.3).
pub const APP_SLICE: &str = "app.slice";

/// What the unit of a shell a terminal starts begins with; 32 lowercase
/// hexadecimal digits and `.service` follow ([`is_terminal`]).
pub const TERMINAL_PREFIX: &str = "app-atomos-console-shell-";

/// The slice of the programs of user `uid`'s session -- its shell's parts
/// among them --: `user-<uid>-session.slice`, a slice of the system's
/// service manager inside the person's own `user-<uid>.slice` (systemd
/// nests a slice by its name's dashes, systemd.slice(5)), root's like
/// every group of that manager that delegates nothing (decisions
/// D-20261223-0720-3, the person's session in the person's slice, and
/// D-20261223-0822, the main manager starts a person's programs). The one
/// writer of the name, which [`session_slices`] places.
#[must_use]
pub fn session_slice(uid: u32) -> String {
    format!("user-{uid}-session.slice")
}

/// The slice of the apps of the person `person`: `user-<person>-app.slice`,
/// a slice of the system's service manager inside the person's own
/// `user-<uid>.slice`, root's as [`session_slice`] is -- where each app of
/// the person's runs as a unit of the system's manager, under its own
/// number or as the person (decision 0396; D-20261223-0720-3, the person's
/// apps in the person's slice). `person` is the person's uid in digits, or
/// `%i` in a template of the person's instances, whose instance is the
/// uid. The one writer of the name.
#[must_use]
pub fn apps_slice(person: &str) -> String {
    format!("user-{person}-app.slice")
}

/// The groups, outermost first, of the system manager's slice `slice` and
/// of the slices systemd places it in, as its group's path below the
/// hierarchy's root: systemd nests a slice by its name's dashes
/// (systemd.slice(5)), so `atomos-test.slice` is the group
/// `atomos.slice/atomos-test.slice`, and `system.slice` is itself alone.
/// `None` where `slice` is no slice's name systemd takes below the root:
/// not ending in `.slice`, or a part between its dashes empty -- the root
/// slice, `-.slice`, among them.
#[must_use]
pub fn slice_groups(slice: &str) -> Option<Vec<String>> {
    let stem = slice.strip_suffix(".slice")?;
    if stem.split('-').any(str::is_empty) {
        return None;
    }
    let mut groups: Vec<String> = stem
        .match_indices('-')
        .map(|(at, _)| format!("{}.slice", stem.get(..at).unwrap_or_default()))
        .collect();
    groups.push(slice.to_owned());
    Some(groups)
}

/// The slices, outermost first, a unit of user `uid`'s session runs
/// directly in: `user.slice`, `user-<uid>.slice`, then
/// [`session_slice`]. What [`session_group`] writes and
/// [`Placement::in_session`] reads.
#[must_use]
pub fn session_slices(uid: u32) -> [String; 3] {
    [
        "user.slice".to_owned(),
        format!("user-{uid}.slice"),
        session_slice(uid),
    ]
}

/// The control group of the system unit `unit` directly in user `uid`'s
/// session slice, as a path from the hierarchy's root:
/// `/user.slice/user-<uid>.slice/user-<uid>-session.slice/<unit>` -- the
/// unit's own group, whose `cgroup.procs` lists the processes of that unit
/// and of no group below it, root's to write, everyone's to read. The one
/// writer of the path, which a service that judges a caller by its unit
/// reads the group's processes at ([`crate::Rule::SystemUnit`]),
/// where it sees no other user's `/proc`; [`Placement::in_session`] reads
/// the same place from a process's own `cgroup` file.
#[must_use]
pub fn session_group(uid: u32, unit: &str) -> String {
    let mut path = String::new();
    for component in session_slices(uid).iter().map(String::as_str).chain([unit]) {
        path.push('/');
        path.push_str(component);
    }
    path
}

/// The control group of the system unit `unit`, as a path from the
/// hierarchy's root, where systemd places a system unit that names no
/// slice of its own: an instance of a template, `<prefix>@<instance>.service`,
/// in its template's slice, `/system.slice/system-<prefix>.slice/<unit>`,
/// the prefix escaped as a unit's name escapes it; any other unit directly
/// in `/system.slice/<unit>` (systemd.special(7), `system-<prefix>.slice`)
/// -- the unit's own group, whose `cgroup.procs` lists the processes of
/// that unit and of no group below it, root's to write, everyone's to read.
/// The one writer of the path, which a service that judges a caller by its
/// system unit reads the group's processes at ([`crate::Rule::SystemUnit`]),
/// where it sees no other user's `/proc`.
#[must_use]
pub fn system_group(unit: &str) -> String {
    match unit.split_once('@') {
        Some((prefix, _)) => format!("/system.slice/system-{}.slice/{unit}", escaped(prefix)),
        None => format!("/system.slice/{unit}"),
    }
}

/// The control group of the system unit `unit` in the system manager's
/// slice `slice`, as a path from the hierarchy's root: the slice nested by
/// its name's dashes as systemd places it ([`slice_groups`]), then the
/// unit -- `atomos-test.slice` and `atomos-testd.service` are
/// `/atomos.slice/atomos-test.slice/atomos-testd.service`. The unit's own
/// group, whose `cgroup.procs` lists the processes of that unit and of no
/// group below it, root's to write, everyone's to read
/// ([`crate::SystemUnit::Slice`]). A slice systemd takes no unit in below
/// the root, which [`crate::admission`] refuses before it asks this, has
/// the unit alone below the root.
#[must_use]
pub fn slice_group(slice: &str, unit: &str) -> String {
    let mut path = String::new();
    for component in slice_groups(slice)
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .chain([unit])
    {
        path.push('/');
        path.push_str(component);
    }
    path
}

/// The system unit of the part `part` of the session's program
/// `program`: `<program>-<part>.service`, as each part of the desktop shell's
/// -- one unit for each part, which the image installs and nobody but
/// root can make or change. The one writer of the name, which the image's
/// units are written by and a service that grants by unit reads them by.
#[must_use]
pub fn session_part(program: &str, part: &str) -> String {
    format!("{program}-{part}.service")
}

/// The system unit of the session's program `program` that runs whole in
/// one unit: `<program>.service`, as `atomos-greeter.service`, the login
/// screen of the greeter's session -- which the image installs and nobody
/// but root can make or change. The one writer of the name, as
/// [`session_part`] is of a part's: the image's unit is written by it, and
/// the compositor that serves the program and the login daemon that
/// answers it read it by it.
#[must_use]
pub fn session_program(program: &str) -> String {
    format!("{program}.service")
}

/// The unit of the system's manager that runs the service a session's
/// D-Bus service file names (`SystemdService=<name>.service`) for the
/// person of user ID `uid`: the instance of its template the person's user
/// ID names, `<name>@<uid>.service` -- `dconf.service` gives
/// `dconf@1000.service`, an app's own unit ([`app_unit`]) the person's
/// instance of it (`atomos_app_id::app_unit_for`). The one mapping of a
/// session's activatable names to the units that run them (the owner,
/// 2026-12-23 08:02 and 08:22, D-20261223-0802, D-20261223-0822: no
/// manager of the person's own, the system's manager starts a person's
/// programs): the person's bus starts a name's unit by it, the image's
/// check holds every session service file to it, and the image's units of
/// a person's session services are templates named by it. Never a
/// transient unit, and never one of a person's own manager. Debian's own
/// files map alike, so that a package's service runs as the person in the
/// system's manager by a template the image lays beside it.
///
/// # Errors
///
/// [`Error::NoSessionService`] where `service` is no name of a service
/// unit (`.service`, of a unit name's bytes), names a template or an
/// instance already (`@`) -- an instance is the person's bus's to name --,
/// or its person's instance would be longer than a unit's name may be.
pub fn person_instance(service: &str, uid: u32) -> Result<String, Error> {
    let refused = || Error::NoSessionService(service.to_owned());
    let stem = service.strip_suffix(SERVICE).ok_or_else(refused)?;
    if !session_stem(stem.as_bytes()) {
        return Err(refused());
    }
    Some(instance(stem, uid))
        .filter(|unit| unit.len() <= UNIT_NAME)
        .ok_or_else(refused)
}

/// What a service unit's name ends with.
const SERVICE: &str = ".service";

/// What the instance of the largest user ID adds to a template's stem:
/// `@4294967295.service`.
const LONGEST_INSTANCE: usize = "@4294967295.service".len();

/// Whether `stem` is a session service's name without `.service`, as
/// [`person_instance`] takes it: not empty, of ASCII letters, digits and
/// `:-_.\` alone -- no `@`, as an instance is the person's bus's to name.
const fn session_stem(stem: &[u8]) -> bool {
    let mut rest = stem;
    while let [byte, after @ ..] = rest {
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_' | b'.' | b'\\')) {
            return false;
        }
        rest = after;
    }
    !stem.is_empty()
}

/// Whether `bytes` end with `end`.
const fn ends_with(bytes: &[u8], end: &[u8]) -> bool {
    let (mut bytes, mut end) = (bytes, end);
    while let ([before @ .., last], [end_before @ .., end_last]) = (bytes, end) {
        if *last != *end_last {
            return false;
        }
        (bytes, end) = (before, end_before);
    }
    end.is_empty()
}

/// A session service a person's instance can be named of for every user
/// ID, as `pipewire.service`: its name checked once, as it is made
/// ([`SessionService::named`]), so that naming an instance of it cannot
/// fail. A constant is made as it compiles, where a name it refuses fails
/// the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionService {
    /// Its name, as `pipewire.service`.
    name: &'static str,
    /// Its name without `.service`, the template's stem.
    stem: &'static str,
}

impl SessionService {
    /// `name` as a session service; `None` where [`person_instance`] would
    /// refuse it for some user ID: no `.service`, a byte of its stem no
    /// session service's name holds, an `@`, or a stem too long for the
    /// instance of the largest user ID.
    #[must_use]
    pub const fn named(name: &'static str) -> Option<Self> {
        let stem = match name.split_at_checked(name.len().saturating_sub(SERVICE.len())) {
            Some((stem, end)) if ends_with(end.as_bytes(), SERVICE.as_bytes()) => stem,
            _ => return None,
        };
        if !session_stem(stem.as_bytes()) || stem.len().saturating_add(LONGEST_INSTANCE) > UNIT_NAME
        {
            return None;
        }
        Some(Self { name, stem })
    }

    /// Its name, as `pipewire.service`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.name
    }

    /// The person's instance of it for user `uid`, as
    /// `pipewire@1000.service`: [`person_instance`]'s, which cannot fail
    /// here.
    #[must_use]
    pub fn instance(self, uid: u32) -> String {
        instance(self.stem, uid)
    }

    /// The person's instance of it for user `uid` without `.service`, as
    /// `pipewire@1000`: the name a program's manifest gives its unit.
    #[must_use]
    pub fn instance_stem(self, uid: u32) -> String {
        instance_stem(self.stem, uid)
    }
}

/// PipeWire's session service, the sound server, as upstream names it:
/// the one name of it that the media module's units and the realtime
/// grant's caller both take.
pub const PIPEWIRE: SessionService = match SessionService::named("pipewire.service") {
    Some(service) => service,
    None => panic!("PipeWire's is a session service"),
};

/// WirePlumber's session service, PipeWire's session manager.
pub const WIREPLUMBER: SessionService = match SessionService::named("wireplumber.service") {
    Some(service) => service,
    None => panic!("WirePlumber's is a session service"),
};

/// The session service of PipeWire's server of PulseAudio's protocol.
pub const PIPEWIRE_PULSE: SessionService = match SessionService::named("pipewire-pulse.service") {
    Some(service) => service,
    None => panic!("PipeWire's PulseAudio server's is a session service"),
};

/// Whether `unit` is the unit of a shell a terminal started: [`TERMINAL_PREFIX`],
/// 32 lowercase hexadecimal digits and `.service`.
#[must_use]
pub fn is_terminal(unit: &str) -> bool {
    terminal_tab(unit).is_some()
}

/// The tab whose shell's unit `unit` is: the 32 lowercase hexadecimal
/// digits between [`TERMINAL_PREFIX`] and `.service`, where `unit` is a
/// terminal's shell's ([`is_terminal`]); `None` for any other unit.
#[must_use]
pub fn terminal_tab(unit: &str) -> Option<&str> {
    unit.strip_prefix(TERMINAL_PREFIX)
        .and_then(|rest| rest.strip_suffix(".service"))
        .filter(|digits| {
            digits.len() == 32
                && digits
                    .bytes()
                    .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Why a control group's file says no group, or a placement is no app's.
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
    /// A unit in the apps' slice named as an app's that is not the app's
    /// own unit, the one the image installs ([`Placement::claim`]): the
    /// app asked only this time, never claimed.
    #[error(
        "{unit} bears the name of the app {app} and is not its own unit, the one the image \
         installs: the app asked only this time, granted nothing"
    )]
    NotInstalled {
        /// The unit, after its slices.
        unit: String,
        /// The app it is named as.
        app: AppId,
    },
    /// A session service's unit no person's instance can be made of
    /// ([`person_instance`]).
    #[error(
        "{0:?} is no unit a person's instance can be made of: a session's service names \
         `<name>.service`, its name of ASCII letters, digits and `:-_.\\` with no `@`, and \
         its person's instance `<name>@<uid>.service` 255 bytes at most"
    )]
    NoSessionService(String),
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

/// An app's claim to run in its own unit, the one the image installs
/// ([`app_unit`]), by the unit's name: made only by [`Placement::claim`],
/// so that no claim is made for an app asked only this time
/// ([`Placement::app`]). It proves nothing by itself -- a unit file or a
/// drop-in the person writes under the app's own unit's name bears the
/// name too --: a service grants by the proof the one judgement of a unit
/// the image installed makes of it, over the manager's description of
/// [`Claim::unit`] (`atomos_systemd_client::unit::Unit::granted`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim(AppId);

impl Claim {
    /// The app.
    #[must_use]
    pub fn app(&self) -> &AppId {
        &self.0
    }

    /// The unit the app claims, its own ([`app_unit`]): the one whose
    /// description its manager is asked for.
    #[must_use]
    pub fn unit(&self) -> String {
        app_unit(self.0.as_str())
    }
}

impl Placement {
    /// The unit, where this is a placement of the system's service manager
    /// directly in user `uid`'s session slice ([`session_slice`]) --
    /// `user.slice`, `user-<uid>.slice`, then that slice --, and `None`
    /// anywhere else: in another person's, in the person's own manager, in
    /// a session's scope, or one slice deeper. Read of a [`Group::system`]
    /// placement, which is the unit's own group and never one below it.
    #[must_use]
    pub fn in_session(&self, uid: u32) -> Option<&str> {
        (self.slices == session_slices(uid)).then_some(self.unit.as_str())
    }

    /// The app whose unit this is -- a unit [`app_named`] reads as the app's,
    /// directly in [`APP_SLICE`], its app ID an [`AppId`] --: its ID; `None`
    /// for a terminal's shell ([`is_terminal`]) and for a unit outside the
    /// apps' slice that is named as no app's. The app asked only this time
    /// (decision 0274): what the process is held to, never what grants it
    /// anything ([`Placement::claim`]).
    ///
    /// # Errors
    ///
    /// [`Error::NoApp`] for every other unit in the apps' slice, and for a
    /// unit named as an app's outside it: never the host (fail closed).
    pub fn app(&self) -> Result<Option<AppId>, Error> {
        let in_apps = self.slices.first().is_some_and(|slice| slice == APP_SLICE);
        let named = app_named(&self.unit);
        if is_terminal(&self.unit) || (!in_apps && named.is_none()) {
            return Ok(None);
        }
        named
            .filter(|_| self.slices == [APP_SLICE])
            .and_then(|id| id.parse().ok())
            .map(Some)
            .ok_or_else(|| Error::NoApp(self.path()))
    }

    /// The app whose own unit this is by its name -- the one [`app_unit`]
    /// names the app's by, directly in [`APP_SLICE`] --, claimed: what a
    /// grant starts from; `None` where [`Placement::app`] says none. A
    /// scope is made only at a call, and an instance's or a launcher's name
    /// any transient unit may take, so either bears whatever name the
    /// person's process chose, and is refused here. A unit file or a
    /// drop-in of the person's own under the app's own unit's name, and a
    /// transient unit of it where the image installs no such app, pass
    /// here: the manager's description of the unit tells them, when the
    /// claim is judged (`atomos_systemd_client::unit::Unit::granted`).
    /// Within one user the group is a hurdle all the same, which a process
    /// may join while the app runs (decision 0216). This crate cannot
    /// prove the unit, so it grants nothing: a claim is all it hands out.
    ///
    /// # Errors
    ///
    /// [`Error::NotInstalled`] for a unit named as an app's in the apps'
    /// slice that is not the app's own, and as [`Placement::app`]'s.
    pub fn claim(&self) -> Result<Option<Claim>, Error> {
        match self.app()? {
            Some(app) if self.unit == app_unit(app.as_str()) => Ok(Some(Claim(app))),
            Some(app) => Err(Error::NotInstalled {
                unit: self.path(),
                app,
            }),
            None => Ok(None),
        }
    }

    /// The slices and the unit, joined by `/`, as an error or a journal
    /// line says them.
    #[must_use]
    pub fn path(&self) -> String {
        let mut path: Vec<&str> = self.slices.iter().map(String::as_str).collect();
        path.push(&self.unit);
        path.join("/")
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
        Ok(Self::from(
            placement.map(Placement::app).transpose()?.flatten(),
        ))
    }
}

impl From<Option<AppId>> for Principal {
    /// The app `app` names, the host for none ([`app_of`]).
    fn from(app: Option<AppId>) -> Self {
        app.map_or(Self::Host, |id| Self::App(id.to_string()))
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
    at(path)
}

/// The group at `path`, from the hierarchy's root: how a group found in
/// the control groups' file system rather than in a process's `cgroup`
/// file is read ([`crate::admission`]).
///
/// # Errors
///
/// [`Error::Path`] for a path that is not absolute or has an empty
/// component, `.` or `..`.
pub fn at(path: &str) -> Result<Group<'_>, Error> {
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
        let manager = crate::manager_group(uid);
        let manager: Vec<&str> = manager.trim_start_matches('/').split('/').collect();
        let Some(below) = self.components.strip_prefix(&manager[..]) else {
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

/// The app the process `pidfd` names runs as in user `uid`'s manager, its
/// files read under `processes` (`/proc` on a machine), the process still
/// there once read: [`placed`], then [`Placement::app`] -- how a service of
/// the person's tells which app a caller is (the portal, the notification
/// daemon, the dock; decision 0227). Read of a caller its service admitted
/// first ([`crate::PersonService`]), which refuses another user's process:
/// the manager read is `uid`'s alone, and would name another user's
/// process the host. `None` for the host: a process of the person's
/// outside every app's unit -- a unit of the session's, a terminal's
/// shell -- or outside the manager.
///
/// # Errors
///
/// As [`placed`]'s; [`Refusal::NoApp`] for a process where apps run that
/// is no app's own unit's, or in an app's unit outside the apps' slice:
/// never the host (fail closed).
pub fn app_of(pidfd: &impl AsFd, uid: u32, processes: &Path) -> Result<Option<AppId>, Refusal> {
    placed(pidfd, uid, processes)?
        .as_ref()
        .map(Placement::app)
        .transpose()
        .map(Option::flatten)
        // `Placement::app` refuses with `Error::NoApp` alone.
        .map_err(Refusal::NoApp)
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
    use atomos_app_id::{AppId, app_named, app_unit, app_unit_for};
    use proptest::prelude::*;

    use super::{
        APP_SLICE, Claim, Error, Placement, Principal, SessionService, TERMINAL_PREFIX, app_of,
        group, is_terminal, read, system_group, terminal_tab,
    };
    use crate::Refusal;

    /// Verifies: REQ-SECRETS-78. Technique: partition. Oracle: reference --
    /// where systemd 257 places `getty@tty1.service` and `cron.service`
    /// (`systemctl status`'s `CGroup:` line on Debian 13).
    #[test]
    fn a_system_unit_s_group_is_where_systemd_places_it() {
        assert_eq!(
            system_group("getty@tty1.service"),
            "/system.slice/system-getty.slice/getty@tty1.service"
        );
        assert_eq!(system_group("cron.service"), "/system.slice/cron.service");
        assert_eq!(
            system_group("atomos-credentials-store@1000.service"),
            "/system.slice/system-atomos\\x2dcredentials\\x2dstore.slice/\
             atomos-credentials-store@1000.service"
        );
    }

    /// Verifies: R22.35. Technique: partition -- an app's own unit, a unit
    /// of the session's, outside the manager, where apps run as no app, a
    /// process whose files do not read. Oracle: specification -- decision
    /// 0227: an app's unit is the app, every other process of the person's
    /// the host, and what runs where apps run as no app is refused.
    #[test]
    fn the_app_a_process_runs_as_is_its_unit_s_or_none_for_the_host() {
        let directory = tempfile::tempdir().expect("a directory");
        let pid = atomos_syscall::process::getpid().expect("ours");
        let pidfd =
            atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
                .expect("a pidfd");
        let at = |path: &str| {
            let processes = directory.path().join(path.replace('/', "_"));
            let process = processes.join(std::process::id().to_string());
            std::fs::create_dir_all(&process).expect("made");
            std::fs::write(process.join("cgroup"), format!("0::{path}\n")).expect("written");
            processes
        };
        let person = "/user.slice/user-1000.slice/user@1000.service";
        let own = at(&format!("{person}/app.slice/app-org.x.App.service"));
        let app = app_of(&pidfd, 1000, &own);
        assert!(
            matches!(&app, Ok(Some(app)) if app.as_str() == "org.x.App"),
            "{app:?}"
        );
        for host in [
            format!("{person}/session.slice/atomos-clocks-alarms.service"),
            "/system.slice/cron.service".to_owned(),
        ] {
            let told = app_of(&pidfd, 1000, &at(&host));
            assert!(matches!(told, Ok(None)), "{host}: {told:?}");
        }
        let refused = app_of(
            &pidfd,
            1000,
            &at(&format!("{person}/app.slice/run-u7.scope")),
        );
        assert!(
            matches!(refused, Err(Refusal::NoApp(Error::NoApp(_)))),
            "{refused:?}"
        );
        let unread = app_of(&pidfd, 1000, &directory.path().join("none"));
        assert!(
            matches!(unread, Err(Refusal::Unreadable { .. })),
            "{unread:?}"
        );
    }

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
            placed_in(&["app.slice"], "app--org.x-12.scope"),
            placed_in(&["app.slice", "app-org.x.slice"], "run-u7.scope"),
            placed_in(&["app.slice"], "app-org.x@.service"),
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

    /// Verifies: R18.1. Technique: partition. Oracle: specification
    /// (decision 0396 point 4: the person's app slice; systemd.slice(5):
    /// a slice nested by its name's dashes).
    ///
    /// The person's apps' slice lies beside the session's in the person's
    /// own, and a template of the person's instances names it by `%i`.
    #[test]
    fn the_person_s_apps_slice_is_beside_the_session_s_in_the_person_s_own() {
        assert_eq!(super::apps_slice("1000"), "user-1000-app.slice");
        assert_eq!(super::apps_slice("%i"), "user-%i-app.slice");
        assert_eq!(
            super::slice_groups(&super::apps_slice("990")),
            Some(vec![
                "user.slice".to_owned(),
                "user-990.slice".to_owned(),
                "user-990-app.slice".to_owned()
            ])
        );
    }

    /// Requirement: a part of the session is the system unit the image
    /// installs directly in the person's session slice (D-20261223-0720-3,
    /// D-20261222-2030). Technique: equivalence partitioning of
    /// the places a process's group can name. Oracle: systemd's nesting of
    /// a slice by its name (systemd.slice(5)) and the one place written.
    #[test]
    fn a_session_s_part_is_its_system_unit_directly_in_the_person_s_session_slice() {
        assert_eq!(super::session_slice(1000), "user-1000-session.slice");
        // A slice's group is nested by its name's dashes, as systemd
        // places it (systemd.slice(5)); the session's slice among them.
        let groups = |slice: &str| super::slice_groups(slice);
        assert_eq!(
            groups("system.slice"),
            Some(vec!["system.slice".to_owned()])
        );
        assert_eq!(
            groups("atomos-test.slice"),
            Some(vec![
                "atomos.slice".to_owned(),
                "atomos-test.slice".to_owned()
            ])
        );
        assert_eq!(
            groups(&super::session_slice(990)),
            Some(super::session_slices(990).to_vec())
        );
        for none in [
            "",
            ".slice",
            "-.slice",
            "a--b.slice",
            "-a.slice",
            "a-.slice",
            "atomos-test",
        ] {
            assert_eq!(groups(none), None, "{none:?}");
        }
        assert_eq!(
            super::session_part("atomos-example", "panel"),
            "atomos-example-panel.service"
        );
        assert_eq!(
            super::session_program("atomos-greeter"),
            "atomos-greeter.service"
        );
        assert_eq!(
            super::session_group(990, "atomos-greeter.service"),
            "/user.slice/user-990.slice/user-990-session.slice/atomos-greeter.service"
        );
        let unit = "atomos-example-panel.service";
        let text = format!("0::/user.slice/user-1000.slice/user-1000-session.slice/{unit}\n");
        let system = group(&text).map(|group| group.system());
        assert_eq!(
            system.as_ref().map(|placement| placement
                .as_ref()
                .and_then(|placement| placement.in_session(1000))),
            Ok(Some(unit))
        );
        // The same name anywhere else is no part of this person's session.
        for (slices, uid) in [
            (
                &["user.slice", "user-1000.slice", "user-1000-session.slice"][..],
                1001,
            ),
            (
                &["user.slice", "user-1001.slice", "user-1001-session.slice"][..],
                1000,
            ),
            (
                &["user.slice", "user-1000.slice", "user-1000-app.slice"][..],
                1000,
            ),
            (&["user.slice", "user-1000.slice"][..], 1000),
            (&["user.slice", "user-1000-session.slice"][..], 1000),
            (
                &[
                    "user.slice",
                    "user-1000.slice",
                    "user-1000-session.slice",
                    "user-1000-session-x.slice",
                ][..],
                1000,
            ),
            (&["system.slice"][..], 1000),
            (&[][..], 1000),
        ] {
            assert_eq!(
                placed(slices, unit).in_session(uid),
                None,
                "{slices:?} {uid}"
            );
        }
        // A group below the unit's own -- one a delegating unit made -- is
        // no system unit's own, so never a part (fail closed).
        let below = format!("0::/user.slice/user-1000.slice/user-1000-session.slice/{unit}/x\n");
        assert_eq!(group(&below).map(|group| group.system()), Ok(None));
        // The person's own manager's unit of that name is no part either.
        let managed = format!(
            "0::/user.slice/user-1000.slice/user@1000.service/user-1000-session.slice/{unit}\n"
        );
        assert_eq!(group(&managed).map(|group| group.system()), Ok(None));
        // Nor is a session's scope.
        let scope = "0::/user.slice/user-1000.slice/session-2.scope\n";
        assert_eq!(
            group(scope).map(|group| group
                .system()
                .and_then(|placement| placement.in_session(1000).map(str::to_owned))),
            Ok(None)
        );
    }

    /// The app ID `text`, which the test holds to be one.
    fn id(text: &str) -> AppId {
        text.parse().expect("an app's ID")
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0227 as amended: a unit of the app's in the apps' slice,
    /// its own, an instance or a scope, a launcher's or none, is the app.
    #[test]
    fn an_app_s_unit_in_the_apps_slice_names_the_app() {
        for (unit, app) in [
            ("app-org.gnome.Calculator.service", "org.gnome.Calculator"),
            (
                "app-org.example.Sound\\x2dRecorder.service",
                "org.example.Sound-Recorder",
            ),
            ("app-org.x@1.service", "org.x"),
            ("app-gnome-org.x@1.service", "org.x"),
            (
                "app-org.chromium.Chromium-2468389.scope",
                "org.chromium.Chromium",
            ),
            ("app-gnome-org.x-12.scope", "org.x"),
            ("app-org\\x2dx.y.service", "org-x.y"),
        ] {
            assert_eq!(
                placed(&["app.slice"], unit).app(),
                Ok(Some(id(app))),
                "{unit}"
            );
        }
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0227 and the Console's host service (roadmap M22.24): a
    /// terminal's shell is the host, and nothing named almost so is.
    #[test]
    fn a_terminal_s_shell_is_the_host_and_nothing_like_it_is() {
        let shell = format!("{TERMINAL_PREFIX}{}.service", "0a".repeat(16));
        assert!(is_terminal(&shell));
        assert_eq!(terminal_tab(&shell), Some("0a".repeat(16).as_str()));
        assert_eq!(app_named(&shell), None);
        assert_eq!(placed(&["app.slice"], &shell).app(), Ok(None));
        for unlike in [
            format!("{TERMINAL_PREFIX}{}.service", "0A".repeat(16)),
            format!("{TERMINAL_PREFIX}{}.service", "0a".repeat(15)),
            format!("{TERMINAL_PREFIX}{}.scope", "0a".repeat(16)),
            format!("{TERMINAL_PREFIX}{}g.service", "0a".repeat(15)),
            "app-atomos-console-shell-.service".to_owned(),
        ] {
            assert!(!is_terminal(&unlike), "{unlike}");
            assert_eq!(terminal_tab(&unlike), None, "{unlike}");
            assert!(
                matches!(placed(&["app.slice"], &unlike).app(), Err(Error::NoApp(_))),
                "{unlike}"
            );
        }
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0227: a process outside the apps' slice in a unit named as
    /// no app's is the host's.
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

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0227 as amended: everything else in the apps' slice, and a
    /// unit named as an app's anywhere else, is refused, never the host.
    #[test]
    fn every_other_unit_in_the_apps_slice_or_named_as_an_app_s_is_refused() {
        for (placement, said) in [
            // Named as no app's.
            (
                placed(&["app.slice", "app-org.x.slice"], "run-u7.scope"),
                "app.slice/app-org.x.slice/run-u7.scope",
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
                placed(&["app.slice"], "app-org.x.scope"),
                "app.slice/app-org.x.scope",
            ),
            (
                placed(&["app.slice"], "app-org..x.service"),
                "app.slice/app-org..x.service",
            ),
            // Named as an app's whose app ID is no well-known name.
            (
                placed(&["app.slice"], "app-x.service"),
                "app.slice/app-x.service",
            ),
            (
                placed(&["app.slice"], "app-chromium-12.scope"),
                "app.slice/app-chromium-12.scope",
            ),
            (
                placed(&["app.slice"], "app-org.x-12.service"),
                "app.slice/app-org.x-12.service",
            ),
            // An app's unit in a slice of its own, or outside the apps'.
            (
                placed(&["app.slice", "app-org.x.slice"], "app-org.x.service"),
                "app.slice/app-org.x.slice/app-org.x.service",
            ),
            (
                placed(&["session.slice"], "app-org.x.service"),
                "session.slice/app-org.x.service",
            ),
            (
                placed(&["session.slice"], "app-chromium-12.scope"),
                "session.slice/app-chromium-12.scope",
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

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0274 as the coordinator ruled it: only the app's own unit,
    /// the one the image installs (`app-<AppID>.service`), is claimed; a
    /// scope, an instance or a launcher's unit bearing the app's name is
    /// the app asked only this time, and refused where it would be claimed.
    #[test]
    fn only_an_app_s_own_unit_is_claimed_and_a_unit_bearing_its_name_is_not() {
        for (unit, app) in [
            (
                "app-de.ts13.atomos.SystemSettings.service",
                "de.ts13.atomos.SystemSettings",
            ),
            (
                "app-org.example.Sound\\x2dRecorder.service",
                "org.example.Sound-Recorder",
            ),
        ] {
            let claimed = placed(&["app.slice"], unit).claim();
            assert_eq!(claimed, Ok(Some(Claim(id(app)))), "{unit}");
            assert_eq!(
                claimed
                    .ok()
                    .flatten()
                    .map(|own| (own.app().clone(), own.unit())),
                Some((id(app), unit.to_owned()))
            );
        }
        for (unit, app) in [
            (
                "app-de.ts13.atomos.SystemSettings-4711.scope",
                "de.ts13.atomos.SystemSettings",
            ),
            ("app-gnome-org.x-12.scope", "org.x"),
            ("app-org.x@1.service", "org.x"),
            ("app-gnome-org.x.service", "org.x"),
            // An escape of a letter names the app, and is no name the image
            // gives its unit.
            ("app-org.\\x41pp.service", "org.App"),
        ] {
            let placement = placed(&["app.slice"], unit);
            assert_eq!(placement.app(), Ok(Some(id(app))), "{unit}");
            assert_eq!(
                placement.claim(),
                Err(Error::NotInstalled {
                    unit: format!("app.slice/{unit}"),
                    app: id(app),
                }),
                "{unit}"
            );
        }
        // The host claims no app, and what is refused as an app is refused
        // as a claim too.
        let shell = format!("{TERMINAL_PREFIX}{}.service", "0a".repeat(16));
        assert_eq!(placed(&["app.slice"], &shell).claim(), Ok(None));
        assert_eq!(placed(&["session.slice"], "a.service").claim(), Ok(None));
        assert_eq!(
            placed(&["session.slice"], "app-org.x.service").claim(),
            Err(Error::NoApp("session.slice/app-org.x.service".to_owned()))
        );
        assert_eq!(
            Error::NotInstalled {
                unit: "app.slice/app-org.x-1.scope".to_owned(),
                app: id("org.x"),
            }
            .to_string(),
            "app.slice/app-org.x-1.scope bears the name of the app org.x and is not its own \
             unit, the one the image installs: the app asked only this time, granted nothing"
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
        #![proptest_config(atomos_testkit::properties::configuration())]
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

        /// Verifies: R22.35. Technique: property. Oracle: invariant -- what
        /// runs in the apps' slice is the app its unit's name names there,
        /// or refused, never the host (decision 0227).
        #[test]
        fn a_unit_in_the_apps_slice_is_its_app_or_refused_never_the_host(
            slices in proptest::collection::vec("[a-z-]{1,8}\\.slice", 0..3),
            unit in "(app-)?([a-z]{1,4}-)?[a-z.@\\\\x2d-]{0,12}\\.(service|scope)",
        ) {
            let mut placement = placed(&["app.slice"], &unit);
            placement.slices.extend(slices);
            match placement.app() {
                Ok(Some(id)) => {
                    prop_assert_eq!(app_named(&unit), Some(id.to_string()));
                    prop_assert_eq!(placement.slices, vec![APP_SLICE.to_owned()]);
                }
                Ok(None) => prop_assert!(false, "{placement:?} read as the host"),
                Err(error) => prop_assert!(matches!(error, Error::NoApp(_))),
            }
        }

        /// Verifies: R22.35. Technique: property. Oracle: invariant -- an
        /// app is claimed only in the unit the image names its own by, and
        /// wherever it is the app asked only this time and in no other unit
        /// (decision 0274).
        #[test]
        fn an_app_is_claimed_only_in_its_own_unit(
            slices in proptest::collection::vec("[a-z-]{1,8}\\.slice", 0..2),
            unit in "(app-)?([a-z]{1,4}-)?[a-z.@\\\\x2d-]{0,12}(-[0-9]{1,4})?\\.(service|scope)",
        ) {
            let mut placement = placed(&["app.slice"], &unit);
            placement.slices.extend(slices);
            match (placement.app(), placement.claim()) {
                (Ok(Some(app)), Ok(Some(own))) => {
                    prop_assert_eq!(own.app(), &app);
                    prop_assert_eq!(&unit, &app_unit(app.as_str()));
                }
                (Ok(Some(app)), Err(Error::NotInstalled { app: named, .. })) => {
                    prop_assert_eq!(&named, &app);
                    prop_assert_ne!(&unit, &app_unit(app.as_str()));
                }
                (Ok(None), Ok(None)) => {}
                (Err(asked), Err(granted)) => prop_assert_eq!(asked, granted),
                (asked, granted) => prop_assert!(false, "{asked:?} {granted:?}"),
            }
        }
        /// Verifies: R22.35. Technique: property. Oracle: relation -- the
        /// unit the image names an app's by (`atomos_app_id::app_unit`),
        /// in the apps' slice, is that app's, whatever `-` its ID holds.
        #[test]
        fn an_app_s_own_unit_in_the_apps_slice_is_the_app(
            elements in proptest::collection::vec("[A-Za-z_][A-Za-z0-9_-]{0,80}", 2..5),
        ) {
            if let Ok(app) = elements.join(".").parse::<AppId>() {
                let unit = app_unit(app.as_str());
                prop_assert_eq!(placed(&["app.slice"], &unit).app(), Ok(Some(app)));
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

        /// Requirement: the group a service reads a session's unit's
        /// processes at is the place a process of that unit reads as its
        /// own (D-20261223-0720-3; block greeterunit). Technique: property.
        /// Oracle: relation -- [`session_group`] read back by [`group`]
        /// is that unit's own group directly in that person's session
        /// slice, and no other person's.
        #[test]
        fn a_session_s_group_is_read_back_as_its_unit_in_the_person_s_session(
            uid in any::<u32>(),
            unit in "[a-z][a-z-]{0,20}\\.service",
        ) {
            let text = format!("0::{}\n", super::session_group(uid, &unit));
            let placement = group(&text).ok().and_then(|group| group.system());
            prop_assert_eq!(
                placement.as_ref().and_then(|placement| placement.in_session(uid)),
                Some(unit.as_str())
            );
            prop_assert_eq!(
                placement.and_then(|placement| placement.in_session(uid.wrapping_add(1)).map(str::to_owned)),
                None
            );
        }

        #[test]
        fn arbitrary_text_reads_or_is_refused_never_a_panic(text in "\\PC{0,200}", uid in any::<u32>()) {
            if let Ok(Some(placement)) = read(&text, uid) {
                prop_assert!(placement.slices.iter().all(|slice| slice.rsplit_once('.').is_some_and(|(_, kind)| kind == "slice")));
            }
        }

        /// Requirement: the person's bus activates an app by the app's own
        /// unit, as a person's instance of it (decision 0239,
        /// D-20261223-0822): the one mapping and the app's name function
        /// agree. Technique: property, metamorphic -- the mapping of the
        /// app's own unit against the app's instance written directly.
        /// Oracle: [`app_unit_for`].
        #[test]
        fn an_app_s_own_unit_maps_to_the_person_s_instance_of_it(
            elements in proptest::collection::vec("[A-Za-z_][A-Za-z0-9_-]{0,12}", 2..5),
            uid in any::<u32>(),
        ) {
            let app = elements.join(".");
            prop_assert_eq!(super::person_instance(&app_unit(&app), uid), Ok(app_unit_for(&app, uid)));
        }

        /// Requirement: whatever a service file names is mapped to a
        /// unit's name of the person's, or refused (decision 0228's
        /// amendment of 2026-12-26). Technique: property over arbitrary
        /// text. Oracle: the instance's form and systemd's bound of a
        /// unit's name.
        #[test]
        fn any_text_maps_to_a_person_s_instance_or_is_refused(service in "\\PC{0,80}", uid in any::<u32>()) {
            match super::person_instance(&service, uid) {
                Ok(unit) => {
                    prop_assert!(unit.len() <= 255);
                    prop_assert_eq!(unit.strip_suffix(&format!("@{uid}.service")), service.strip_suffix(".service"));
                    prop_assert!(!service.trim_end_matches(".service").contains('@'));
                }
                Err(error) => prop_assert_eq!(error, Error::NoSessionService(service)),
            }
        }

        /// Requirement: a session service checked once names every
        /// person's instance [`person_instance`] names of it, and is
        /// refused where that refuses it for some user (review of
        /// 01-sessionunits, finding 7). Technique: property over arbitrary
        /// text, against the largest user ID. Oracle: [`person_instance`].
        #[test]
        fn a_session_service_is_named_where_every_person_s_instance_is(
            service in prop_oneof!["\\PC{0,80}", "[A-Za-z0-9:_.\\\\@-]{0,240}\\.service"],
            uid in any::<u32>(),
        ) {
            let name: &'static str = Box::leak(service.clone().into_boxed_str());
            match (SessionService::named(name), super::person_instance(&service, u32::MAX)) {
                (Some(named), Ok(_)) => {
                    prop_assert_eq!(named.word(), name);
                    prop_assert_eq!(Ok(named.instance(uid)), super::person_instance(&service, uid));
                    prop_assert_eq!(format!("{}.service", named.instance_stem(uid)), named.instance(uid));
                }
                (None, Err(_)) => {}
                (named, longest) => prop_assert!(false, "{named:?} beside {longest:?}"),
            }
        }
    }

    /// Requirement: a session service checked once is refused at the
    /// boundaries [`person_instance`] refuses for the largest user ID, and
    /// named at those it names (review of 01-sessionunits, finding 7).
    /// Technique: boundary-value analysis -- the stem's length at systemd's
    /// bound for the instance of `u32::MAX`, and the stems that are none.
    /// Oracle: systemd's `UNIT_NAME_MAX`, less `@4294967295.service`.
    #[test]
    fn a_session_service_is_refused_at_the_boundaries_of_its_name() {
        let longest: &'static str =
            Box::leak(format!("{}.service", "a".repeat(236)).into_boxed_str());
        let over: &'static str = Box::leak(format!("{}.service", "a".repeat(237)).into_boxed_str());
        let named = SessionService::named(longest).expect("the longest stem");
        assert_eq!(named.instance(u32::MAX).len(), 255);
        assert_eq!(SessionService::named(over), None);
        for refused in [
            ".service",
            "a@b.service",
            "pipewire",
            "pipewire.socket",
            "a b.service",
            "service",
            // `.service`'s length back from the end falls inside a letter.
            "\u{e9}.servic",
            "",
        ] {
            assert_eq!(SessionService::named(refused), None, "{refused:?}");
        }
        let pipewire = SessionService::named("pipewire.service").expect("PipeWire's");
        assert_eq!(pipewire.word(), "pipewire.service");
        assert_eq!(pipewire.instance(1000), "pipewire@1000.service");
        assert_eq!(pipewire.instance_stem(1000), "pipewire@1000");
    }

    /// Requirement: a session's activatable name is started as the
    /// person's instance of the unit its service file names, Debian's own
    /// files alike (decision 0228's amendment of 2026-12-26; the brief
    /// sessionactivation, item 1). Technique: equivalence partitioning --
    /// Debian's files on the desktop image, an app's own unit, and each
    /// class of a name that is none: another kind of unit, a template, an
    /// instance, a byte no unit's name has, an empty name -- and boundary
    /// analysis on the longest name. Oracle: the files' `SystemdService=`
    /// (dconf-service 0.40, xdg-desktop-portal 1.20) and
    /// systemd's `UNIT_NAME_MAX`.
    #[test]
    fn a_session_service_s_unit_maps_to_the_person_s_instance_of_its_template() {
        for (service, unit) in [
            ("dconf.service", "dconf@1000.service"),
            (
                "xdg-desktop-portal.service",
                "xdg-desktop-portal@1000.service",
            ),
            ("glib-pacrunner.service", "glib-pacrunner@1000.service"),
            (
                "app-de.ts13.atomos.Clocks.service",
                "app-de.ts13.atomos.Clocks@1000.service",
            ),
            (
                "dbus-org.example.Escaped\\x2dName.service",
                "dbus-org.example.Escaped\\x2dName@1000.service",
            ),
        ] {
            assert_eq!(
                super::person_instance(service, 1000).as_deref(),
                Ok(unit),
                "{service}"
            );
        }
        for refused in [
            "dconf",
            "dconf.socket",
            "dconf@.service",
            "dconf@1000.service",
            ".service",
            "dconf service.service",
            "dconf/x.service",
            "",
        ] {
            assert_eq!(
                super::person_instance(refused, 1000),
                Err(Error::NoSessionService(refused.to_owned())),
                "{refused}"
            );
        }
        // The longest name whose instance of the longest user ID is a
        // unit's name, and one byte more.
        let longest = 255 - "@4294967295.service".len();
        let fits = format!("{}.service", "a".repeat(longest));
        assert_eq!(
            super::person_instance(&fits, u32::MAX).map(|unit| unit.len()),
            Ok(255)
        );
        let over = format!("{}.service", "a".repeat(longest + 1));
        assert!(super::person_instance(&over, u32::MAX).is_err());
        assert!(
            super::person_instance(&over, 0).is_ok(),
            "a shorter user ID fits"
        );
        assert!(
            Error::NoSessionService("x".to_owned())
                .to_string()
                .starts_with("\"x\" is no unit a person's instance can be made of")
        );
    }
}
