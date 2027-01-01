// SPDX-License-Identifier: Apache-2.0

//! A unit as systemd's manager has it on the bus: its object, at its name
//! escaped as systemd escapes it; what the manager says of it ([`Unit`],
//! [`Listed`]); the one judgement of whether it is as the image installed
//! it ([`Unit::installed`], [`Installed`]), and of an app's claim to its
//! own unit by the same description ([`Unit::granted`], [`InstalledApp`]);
//! and the properties every unit has.

use std::fmt;

use atomos_app_id::AppId;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::{Array, Value};
use atomos_peer::unit::Claim;

use crate::call::{Call, Error, Property};
use crate::interface::{UNIT, UNIT_INTERFACE, UNITS};
use crate::manager::Instance;

/// The object of a unit at its manager:
/// `/org/freedesktop/systemd1/unit/<its name escaped>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnitPath(String);

impl UnitPath {
    /// The object of the unit `name`, as the manager names it whether the
    /// unit is loaded or not: its name escaped as systemd's
    /// `bus_label_escape` escapes it (`sd_bus_path_encode(3)`) -- every
    /// byte but an ASCII letter, and a digit past the first, written `_`
    /// and its two lower-case hexadecimal digits; the empty name a lone
    /// `_`.
    #[must_use]
    pub fn of(name: &str) -> Self {
        Self(format!("{UNITS}/{}", escaped(name.as_bytes())))
    }

    /// The object at `path`, where it is one of a unit: below the units'
    /// path, one step down.
    #[must_use]
    pub fn read(path: &str) -> Option<Self> {
        let label = path.strip_prefix(UNITS)?.strip_prefix('/')?;
        (!label.is_empty() && !label.contains('/')).then(|| Self(path.to_owned()))
    }

    /// The name of the unit, the escaping undone as systemd's
    /// `bus_label_unescape` undoes it: `None` where the bytes are no UTF-8.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        let label = self.0.strip_prefix(UNITS)?.strip_prefix('/')?;
        String::from_utf8(unescaped(label)).ok()
    }
}

impl AsRef<str> for UnitPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UnitPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// `label` escaped for an object path's element, as systemd escapes it.
fn escaped(label: &[u8]) -> String {
    if label.is_empty() {
        return "_".to_owned();
    }
    let mut escaped = String::with_capacity(label.len());
    for (at, &byte) in label.iter().enumerate() {
        if byte.is_ascii_alphabetic() || (at > 0 && byte.is_ascii_digit()) {
            escaped.push(char::from(byte));
        } else {
            escaped.push('_');
            escaped.push_str(&atomos_hexadecimal::encode([byte]));
        }
    }
    escaped
}

/// The bytes `label` was escaped from, as systemd's `bus_label_unescape`
/// reads it back: a lone `_` the empty label; `_` and two hexadecimal digits
/// a byte; any other byte itself, and so an `_` that begins no escape -- too
/// near the end, or before what is no hexadecimal digit -- which systemd
/// takes literally.
fn unescaped(label: &str) -> Vec<u8> {
    let label = label.as_bytes();
    if label == b"_" {
        return Vec::new();
    }
    let mut bytes = Vec::with_capacity(label.len());
    let mut at = 0;
    while let Some(&byte) = label.get(at) {
        let escape = match (byte, label.get(at + 1..at + 3)) {
            (b'_', Some(&[high, low])) => digit(high).zip(digit(low)),
            _ => None,
        };
        if let Some((high, low)) = escape {
            bytes.push(high << 4 | low);
            at += 3;
        } else {
            bytes.push(byte);
            at += 1;
        }
    }
    bytes
}

/// The value of the hexadecimal digit `byte`, of either case.
fn digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// A unit's state of activation (`ActiveState`, `systemd.unit(5)`'s
/// "high-level unit activation state").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActiveState {
    /// Started, bound, plugged in: running.
    Active,
    /// Running, and reloading its configuration.
    Reloading,
    /// Stopped.
    Inactive,
    /// Stopped after it failed.
    Failed,
    /// Being started.
    Activating,
    /// Being stopped.
    Deactivating,
    /// Inactive while maintenance is done (`Clean`).
    Maintenance,
    /// Running while new mounts are put into its namespace.
    Refreshing,
}

impl ActiveState {
    /// Every state, in `systemd.unit(5)`'s order.
    pub const ALL: [Self; 8] = [
        Self::Active,
        Self::Reloading,
        Self::Inactive,
        Self::Failed,
        Self::Activating,
        Self::Deactivating,
        Self::Maintenance,
        Self::Refreshing,
    ];

    /// The state as systemd spells it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Reloading => "reloading",
            Self::Inactive => "inactive",
            Self::Failed => "failed",
            Self::Activating => "activating",
            Self::Deactivating => "deactivating",
            Self::Maintenance => "maintenance",
            Self::Refreshing => "refreshing",
        }
    }

    /// The state `word` spells: `None` for a word systemd 257 does not use.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.word() == word)
    }
}

/// How a unit's configuration was loaded (`LoadState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoadState {
    /// Not yet loaded: only named.
    Stub,
    /// Loaded.
    Loaded,
    /// No file of it found.
    NotFound,
    /// A setting of it could not be read.
    BadSetting,
    /// Loading it failed.
    Error,
    /// Merged into another unit, an alias of it.
    Merged,
    /// Masked: linked to `/dev/null`.
    Masked,
}

impl LoadState {
    /// Every state, in systemd's order (`unit_load_state_table`).
    pub const ALL: [Self; 7] = [
        Self::Stub,
        Self::Loaded,
        Self::NotFound,
        Self::BadSetting,
        Self::Error,
        Self::Merged,
        Self::Masked,
    ];

    /// The state as systemd spells it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Stub => "stub",
            Self::Loaded => "loaded",
            Self::NotFound => "not-found",
            Self::BadSetting => "bad-setting",
            Self::Error => "error",
            Self::Merged => "merged",
            Self::Masked => "masked",
        }
    }

    /// The state `word` spells: `None` for a word systemd 257 does not use.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.word() == word)
    }
}

/// A unit as its manager describes it on its unit interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// Its name (`Id`).
    pub id: String,
    /// How its configuration was loaded (`LoadState`).
    pub load_state: LoadState,
    /// Its state of activation (`ActiveState`).
    pub active_state: ActiveState,
    /// Its kind's own state, `running` or `exited` for a service
    /// (`SubState`).
    pub sub_state: String,
    /// Whether it was made at run time rather than read from a file
    /// (`Transient`).
    pub transient: bool,
    /// The file it was read from (`FragmentPath`): its template's, for an
    /// instance; empty for a unit of no file.
    pub fragment: String,
    /// The drop-ins that change it (`DropInPaths`).
    pub drop_ins: Vec<String>,
}

/// Where the file of a unit the image installed and each of its drop-ins
/// are: under `/usr`, the image's own tree, which only root writes and the
/// signed image carries read-only. A person writes their own unit files
/// and drop-ins (`~/.config/systemd/user`, `$XDG_RUNTIME_DIR/systemd`),
/// and a drop-in there could set another `ExecStart=` on the image's unit.
pub const UNIT_FILES: &str = "/usr/";

/// The service manager a unit the image installed is one of, as the
/// directory its file lies in says: systemd's system manager reads the
/// image's units from `/usr/lib/systemd/system`, a user manager -- a
/// person's own -- from `/usr/lib/systemd/user`, and neither from the
/// other's (systemd.unit(5), "Unit File Load Path"). Which manager a caller
/// asked is not the description's word; which manager's unit the
/// description is, its file's directory is, and a grant asks it: a
/// person's own manager's unit is the person's to join, a system unit
/// root's (R22.35, M22.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Manager {
    /// systemd's system manager, PID 1.
    System,
    /// A user's own service manager, `user@<uid>.service`.
    User,
}

impl Manager {
    /// Both managers.
    pub const ALL: [Self; 2] = [Self::System, Self::User];

    /// The directory of the image the manager reads its units from, with
    /// its closing `/`.
    #[must_use]
    pub fn directory(self) -> &'static str {
        match self {
            Self::System => "/usr/lib/systemd/system/",
            Self::User => "/usr/lib/systemd/user/",
        }
    }

    /// The word systemd names it by: `system` or `user`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
        }
    }

    /// The manager whose directory of the image's units `path` lies in.
    fn of(path: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|manager| path.starts_with(manager.directory()))
    }
}

impl fmt::Display for Manager {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A unit as the image installed it: loaded, not transient, its file and
/// every drop-in under [`UNIT_FILES`] and in one service manager's
/// directory of it (rulebook R22.35), and which manager's unit it is
/// ([`Installed::manager`]). Made only by
/// [`Unit::installed`], the one judgement of that, over a description of
/// the unit, so that nothing is granted to a unit, or remembered for it,
/// by its name alone -- what it records is that the judgement ran, on the
/// description its holder's caller read of a manager: the Console and
/// its host service, and the permission model's remembered app and service
/// (`atomos_permissions::subject::Subject::app`, decision 0274) each take
/// it, an app's grant holds it in its [`InstalledApp`], and so does every
/// later judge of a unit the image installed -- the
/// admission's console host (block 22-admission, decision 0216 point 3)
/// among them --, never a copy of the judgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// The unit's name (`Id`).
    id: String,
    /// The manager whose directory its file lies in.
    manager: Manager,
}

impl Installed {
    /// The unit's name, as `app-org.example.Maps.service`.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The service manager whose unit it is, as the directory its file
    /// lies in says: what a grant holds it to -- a service of the image is
    /// a system unit, an app and the Console's host a person's own
    /// manager's.
    #[must_use]
    pub fn manager(&self) -> Manager {
        self.manager
    }
}

/// An app in its own unit as the image installed it: an app's claim to its
/// own unit by the unit's name (`atomos_peer::unit::Placement::claim`)
/// that the manager's description of that unit agrees with
/// ([`Unit::granted`]) -- what a service grants an app something by,
/// never the claim alone: the Console's host service a shell, first
/// (`atomos_console_model::unit::console`). Made only there: its fields are private, and
/// no function of this crate's but that one makes it, so no caller builds
/// one as a value --
///
/// ```compile_fail
/// use atomos_app_id::AppId;
///
/// use atomos_systemd_client::unit::{Installed, InstalledApp};
///
/// fn forged(app: AppId, unit: Installed) -> InstalledApp {
///     InstalledApp { app, unit }
/// }
/// ```
///
/// -- the same text compiles inside this crate, whose tests hold the two
/// equal, so the example fails for the private fields and nothing else.
/// What it records, as [`Installed`] does, is that the judgement ran on
/// the description its caller handed in: a [`Unit`]'s fields are public,
/// as a test builds one, so the proof is as good as the manager the
/// caller asked ([`described`]), and a hand-built `Placement` claims no
/// more than the name it is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledApp {
    /// The app.
    app: AppId,
    /// Its own unit, as the image installed it.
    unit: Installed,
}

impl InstalledApp {
    /// The app.
    #[must_use]
    pub fn app(&self) -> &AppId {
        &self.app
    }

    /// Its own unit, as the image installed it.
    #[must_use]
    pub fn unit(&self) -> &Installed {
        &self.unit
    }
}

atomos_error::error! {
    /// Why an app's claim to its own unit grants nothing ([`Unit::granted`]).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum NotGranted {
        /// The description is of another unit than the one claimed: it judges
        /// nothing of the claim.
        #[error("the app {app} claims the unit {unit}, and the description is of {described}")]
        Described {
            /// The app.
            app: AppId,
            /// The unit it claims.
            unit: String,
            /// The unit the description names.
            described: String,
        },
        /// The claimed unit is not as the image installed it.
        #[error("the app {app}'s own unit by its name is not as the image installed it")]
        NotInstalled {
            /// The app.
            app: AppId,
            /// Why the unit is not as the image installed it.
            #[source]
            source: NotInstalled,
        },
        /// The claimed unit is installed as another manager's than a person's
        /// own, in which an app runs until 12-appunits moves apps into the
        /// system's manager (D-20261223-0822).
        #[error("the app {app}'s own unit is installed as the {manager} manager's, not a person's own")]
        Manager {
            /// The app.
            app: AppId,
            /// The manager its file's directory says.
            manager: Manager,
        },
    }
}

atomos_error::error! {
    /// Why a unit is not as the image installed it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum NotInstalled {
        /// Its manager did not load it from a file: none found (a unit gone,
        /// or never there), masked, or one whose file did not read.
        #[error("the unit {unit} is {}, not loaded from a file", state.word())]
        NotLoaded {
            /// The unit's name.
            unit: String,
            /// How its manager says it loaded it.
            state: LoadState,
        },
        /// It was made at a call (`systemd-run`, `StartTransientUnit`), under
        /// any name its caller picked.
        #[error("the unit {unit} is transient: made at run time, not installed")]
        Transient {
            /// The unit's name.
            unit: String,
        },
        /// Its file, or a drop-in, is read from outside the image's own tree:
        /// a file the person wrote.
        #[error("the unit {unit} is read from {path:?}, not from under /usr")]
        Outside {
            /// The unit's name.
            unit: String,
            /// The file or the drop-in.
            path: String,
        },
        /// Its file lies under `/usr` and in neither manager's directory of the
        /// image's units ([`Manager::directory`]): no manager loads it from
        /// there, so the description is of no unit the image installed.
        #[error(
            "the unit {unit} is read from {path:?}, from neither /usr/lib/systemd/system nor \
             /usr/lib/systemd/user"
        )]
        NoManager {
            /// The unit's name.
            unit: String,
            /// The file.
            path: String,
        },
        /// A drop-in lies under `/usr` and outside the directory of the
        /// manager its file's directory says, which that manager never reads.
        #[error("the unit {unit} is the {manager} manager's, and its drop-in {path:?} is not")]
        Astray {
            /// The unit's name.
            unit: String,
            /// The manager its file's directory says.
            manager: Manager,
            /// The drop-in.
            path: String,
        },
    }
}

impl Unit {
    /// The unit as the image installed it (rulebook R22.35): loaded, not
    /// transient, its file and every drop-in under [`UNIT_FILES`], with no
    /// part that climbs or stays. The one judgement of that, over a
    /// description of the unit -- the one its caller read of the manager
    /// ([`described`]) --, asking nothing itself: what it holds is that
    /// the description says so, and a description is only as good as the
    /// manager its caller asked.
    ///
    /// **What the description is worth.** A transient unit is made at a
    /// call, under any name the caller picks, an app's among them; a unit
    /// read from a file the person wrote runs what the person wrote. The
    /// manager that describes a unit of a person's own service manager is
    /// the person's own process, and describes the unit as its files were
    /// last loaded: a process of the person's own that runs unconfined may
    /// write a unit file, start it, delete the file and reload the manager,
    /// which then describes the image's file for the process it started
    /// from the person's -- as it may move itself into the group of the
    /// image's unit while that runs (decision 0216: within one user, a
    /// hurdle). What the description holds against is an app: its
    /// confinement writes no unit file or drop-in of the person's, reloads
    /// no manager and moves no process, so an app is the installed unit
    /// only where the image's file started it. The process's own file
    /// (`/proc/<pid>/exe`) would add nothing: the person's unit may start
    /// the image's program under a drop-in's environment. The description
    /// decides. A person's own service manager is asked only while one
    /// serves the session: 01-sessionunits and 01-sessionunits2 move the
    /// person's bus and its activation off it, and the manager itself stays
    /// possible until 12-appunits removes it (D-20261223-0802, with systemd
    /// v263); the refusal of a unit the person wrote stays as long as that
    /// manager can run. The system's manager is root's process, and its
    /// description of a system unit is the rule whole (M22.2).
    ///
    /// **When it is asked.** At each call it judges, after the bus has
    /// named the caller's process by a pidfd and before the call runs, never
    /// kept for another call; the caller judges the process again by its
    /// pidfd after the answer, as much as it says: the Console's host
    /// service that it is still there (`pidfd_ended`), its group read once
    /// before.
    /// The unit's invocation (`InvocationID`) binds nothing more: systemd
    /// names a process by the group it is in, so a process left over from
    /// an earlier start of the same name, or moved into the group, is named
    /// with the invocation that runs now (`GetUnitByPIDFD` alike); a unit
    /// started again between the question and the answer is described as
    /// it runs now, and the process judged again is in it.
    ///
    /// # Errors
    ///
    /// [`NotInstalled`] for a unit not loaded from a file, a transient
    /// unit, one whose file or a drop-in lies outside the image's own
    /// tree, one whose file lies in neither manager's directory of it, and
    /// one with a drop-in outside its manager's.
    pub fn installed(&self) -> Result<Installed, NotInstalled> {
        if self.load_state != LoadState::Loaded {
            return Err(NotInstalled::NotLoaded {
                unit: self.id.clone(),
                state: self.load_state,
            });
        }
        if self.transient {
            return Err(NotInstalled::Transient {
                unit: self.id.clone(),
            });
        }
        match std::iter::once(&self.fragment)
            .chain(&self.drop_ins)
            .find(|path| !the_image_s(path))
        {
            Some(path) => Err(NotInstalled::Outside {
                unit: self.id.clone(),
                path: path.clone(),
            }),
            None => self.placed(),
        }
    }

    /// The unit, its every file under `/usr`, as its manager's: its file
    /// in one manager's directory of the image's units, and every drop-in
    /// in that one's.
    fn placed(&self) -> Result<Installed, NotInstalled> {
        let manager = Manager::of(&self.fragment).ok_or_else(|| NotInstalled::NoManager {
            unit: self.id.clone(),
            path: self.fragment.clone(),
        })?;
        match self
            .drop_ins
            .iter()
            .find(|path| !path.starts_with(manager.directory()))
        {
            Some(path) => Err(NotInstalled::Astray {
                unit: self.id.clone(),
                manager,
                path: path.clone(),
            }),
            None => Ok(Installed {
                id: self.id.clone(),
                manager,
            }),
        }
    }

    /// The app of `claim` in its own unit as the image installed it, where
    /// this, the manager's description of the claimed unit
    /// ([`Claim::unit`]), is of that unit and passes [`Unit::installed`]:
    /// the one proof an app's grant takes. The claim reads the unit's name
    /// alone -- a scope, an instance or a launcher's unit bearing the
    /// app's name is no claim --, and the description tells a unit file or
    /// a drop-in the person wrote under that name, a transient unit of it
    /// and a unit gone; what the description is worth and when it is asked
    /// are [`Unit::installed`]'s. The caller asks the manager the process
    /// is placed in for it, by the claimed unit's name, as it judges the
    /// call.
    ///
    /// # Errors
    ///
    /// [`NotGranted::Described`] for a description of another unit,
    /// [`NotGranted::NotInstalled`] with [`Unit::installed`]'s refusal
    /// under it, and [`NotGranted::Manager`] for a unit installed as the
    /// system manager's: a claim is made in a person's own manager
    /// (`atomos_peer::unit::placed`), and its unit is that manager's.
    pub fn granted(&self, claim: &Claim) -> Result<InstalledApp, NotGranted> {
        let app = claim.app().clone();
        let unit = claim.unit();
        if self.id != unit {
            return Err(NotGranted::Described {
                app,
                unit,
                described: self.id.clone(),
            });
        }
        match self.installed() {
            Ok(unit) if unit.manager == Manager::User => Ok(InstalledApp { app, unit }),
            Ok(unit) => Err(NotGranted::Manager {
                app,
                manager: unit.manager,
            }),
            Err(source) => Err(NotGranted::NotInstalled { app, source }),
        }
    }
}

/// Whether `path` is under [`UNIT_FILES`], with no part that climbs or
/// stays.
fn the_image_s(path: &str) -> bool {
    path.strip_prefix(UNIT_FILES).is_some_and(|rest| {
        rest.split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
    })
}

/// The call that asks the unit at `unit` of the manager `to` for what it
/// is: every property of its unit interface
/// (`org.freedesktop.DBus.Properties.GetAll`), read into a [`Unit`].
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn described(to: Instance<'_>, unit: &UnitPath) -> Result<Call<Unit>, Error> {
    let message = Message::method_call(unit.as_ref(), "GetAll")?
        .with_interface(PROPERTIES)?
        .with_destination(to.name())?
        .with_body(vec![UNIT.into()])?;
    Ok(Call::new(message, "GetAll", |body| {
        let [properties] = body else {
            return None;
        };
        let properties = properties.array()?;
        let value = |name: &str| properties.entry(name).and_then(Value::variant);
        let text = |name: &str| value(name).and_then(Value::string).map(str::to_owned);
        Some(Unit {
            id: text("Id")?,
            load_state: value("LoadState").and_then(load_state)?,
            active_state: value("ActiveState").and_then(active_state)?,
            sub_state: text("SubState")?,
            transient: value("Transient").and_then(Value::boolean)?,
            fragment: text("FragmentPath")?,
            drop_ins: value("DropInPaths").and_then(strings)?,
        })
    }))
}

/// Where a unit is in its course of runs, as its manager says it: its
/// state, the job queued for it, and the run it is in or ended last.
///
/// systemd names each run of a unit by an invocation of its own, sixteen
/// random bytes it takes as the run begins (`InvocationID`,
/// `systemd.exec(5)`), and keeps it after the run ends until the next one
/// begins: a run is told from every other by it, and an invocation other
/// than one read before is a run begun after that reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activation {
    /// Its state of activation (`ActiveState`).
    pub active_state: ActiveState,
    /// Its kind's own state (`SubState`): `auto-restart` for a service
    /// that waits to be started again.
    pub sub_state: String,
    /// The number of the job queued for it, where one is (`Job`).
    pub job: Option<u32>,
    /// The invocation of the run it is in, or ended last (`InvocationID`):
    /// empty where it never ran.
    pub invocation: Vec<u8>,
}

impl Activation {
    /// The activation `properties` say -- a unit interface's, `a{sv}` --
    /// where they hold all four.
    fn of(properties: &Array) -> Option<Self> {
        let value = |name: &str| properties.entry(name).and_then(Value::variant);
        let job = value("Job")?.fields()?;
        let [number, _] = job else {
            return None;
        };
        let invocation = value("InvocationID").and_then(invocation_of)?;
        Some(Self {
            active_state: value("ActiveState").and_then(active_state)?,
            sub_state: value("SubState").and_then(text)?,
            job: Some(number.uint32()?).filter(|&number| number != 0),
            invocation,
        })
    }

    /// The activation `message` says, where it is the manager's
    /// `PropertiesChanged` of the unit interface of the unit at `unit`,
    /// sent by `manager`, its unique name, holding all four properties --
    /// as systemd 257 sends it at every change of them, each with its value
    /// (recorded in the client's fixtures).
    #[must_use]
    pub fn changed(message: &Message, manager: &str, unit: &UnitPath) -> Option<Self> {
        let changed = message.kind() == Kind::Signal
            && message.sender().is_some_and(|sender| *sender == manager)
            && message.path().is_some_and(|path| *path == unit.as_ref())
            && message
                .interface()
                .is_some_and(|interface| *interface == PROPERTIES)
            && message
                .member()
                .is_some_and(|member| *member == "PropertiesChanged");
        let body = message.body().ok().filter(|_| changed)?;
        let [interface, properties, ..] = body else {
            return None;
        };
        properties
            .array()
            .filter(|_| interface.string() == Some(UNIT))
            .and_then(Self::of)
    }
}

/// The call that asks the unit at `unit` of the manager `to` where it is
/// in its course of runs: its unit interface's properties (`GetAll`), read
/// into an [`Activation`].
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn activation(to: Instance<'_>, unit: &UnitPath) -> Result<Call<Activation>, Error> {
    let message = Message::method_call(unit.as_ref(), "GetAll")?
        .with_interface(PROPERTIES)?
        .with_destination(to.name())?
        .with_body(vec![UNIT.into()])?;
    Ok(Call::new(message, "GetAll", |body| match body {
        [properties] => properties.array().and_then(Activation::of),
        _ => None,
    }))
}

/// The call that holds the unit at `unit` of the manager `to` loaded for
/// the caller (`Ref` of its unit interface): systemd collects no unit a
/// client on the bus holds, until the client lets it go (`Unref`) or
/// leaves the bus, which lets go of all it held
/// (`org.freedesktop.systemd1(5)`). A unit at rest that nothing else holds
/// is collected at the manager's next turn, and a start then loads it anew,
/// its first change said by `UnitNew` and its course of runs forgotten.
/// Answers nothing.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn referenced(to: Instance<'_>, unit: &UnitPath) -> Result<Call<()>, Error> {
    let message = Message::method_call(unit.as_ref(), "Ref")?
        .with_interface(UNIT_INTERFACE)?
        .with_destination(to.name())?;
    Ok(Call::new(message, "Ref", |body| {
        body.is_empty().then_some(())
    }))
}

/// The rule of the changes to the unit interface of the unit at `unit`,
/// sent by the manager `from`: those of one unit alone, so that no other
/// unit's change wakes whoever listens ([`Activation::changed`]).
///
/// # Errors
///
/// [`Error::Rule`]: never, for a unit's object and the names an
/// [`Instance`] has.
pub fn changes(from: Instance<'_>, unit: &UnitPath) -> Result<MatchRule, Error> {
    Ok(MatchRule::new()
        .kind(Kind::Signal)
        .sender(from.name())
        .and_then(|rule| rule.interface(PROPERTIES.word()))
        .and_then(|rule| rule.member("PropertiesChanged"))
        .and_then(|rule| rule.path(unit.as_ref()))
        .and_then(|rule| rule.argument(0, UNIT))?)
}

/// A unit as the manager lists it (`ListUnits`' `a(ssssssouso)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its name.
    pub name: String,
    /// What it says it is.
    pub description: String,
    /// How its configuration was loaded.
    pub load_state: LoadState,
    /// Its state of activation.
    pub active_state: ActiveState,
    /// Its kind's own state.
    pub sub_state: String,
    /// The unit it follows the state of, where it follows one: empty
    /// where it does not.
    pub following: String,
    /// Its object.
    pub path: UnitPath,
    /// The job queued for it, where there is one: its number, its kind
    /// (`start`, `stop`) and its object.
    pub job: Option<(u32, String, ObjectPath)>,
}

impl Listed {
    /// The unit `value` lists: `None` for a value of another shape.
    pub(crate) fn read(value: &Value) -> Option<Self> {
        let [
            name,
            description,
            load,
            active,
            sub,
            following,
            path,
            job_id,
            job_type,
            job_path,
        ] = value.fields()?
        else {
            return None;
        };
        let text = |value: &Value| value.string().map(str::to_owned);
        let job_id = job_id.uint32()?;
        Some(Self {
            name: text(name)?,
            description: text(description)?,
            load_state: load.string().and_then(LoadState::read)?,
            active_state: active.string().and_then(ActiveState::read)?,
            sub_state: text(sub)?,
            following: text(following)?,
            path: path.object_path().and_then(|path| UnitPath::read(path))?,
            job: match (job_id, text(job_type)?, job_path.object_path()?) {
                (0, _, _) => None,
                (id, kind, path) => Some((id, kind, path.clone())),
            },
        })
    }
}

/// A unit's state of activation.
pub const ACTIVE_STATE: Property<ActiveState> = Property::new(UNIT, "ActiveState", active_state);

/// Its kind's own state.
pub const SUB_STATE: Property<String> = Property::new(UNIT, "SubState", text);

/// Whether its processes are frozen (`FreezerState`): `running`,
/// `freezing`, `frozen` or `thawing`.
pub const FREEZER_STATE: Property<String> = Property::new(UNIT, "FreezerState", text);

/// What the manager does with the machine once the unit has ended well
/// (`SuccessAction`): `none`, or a restart or power-off of some force,
/// as `systemd.unit(5)` names them.
pub const SUCCESS_ACTION: Property<String> = Property::new(UNIT, "SuccessAction", text);

/// An invocation, `ay` (`InvocationID`), as its bytes: empty where the
/// unit never ran.
pub(crate) fn invocation_of(value: &Value) -> Option<Vec<u8>> {
    Some(
        value
            .array()
            .filter(|bytes| *bytes.element() == Type::Byte)?
            .items()
            .iter()
            .filter_map(Value::byte)
            .collect(),
    )
}

/// `value` as text.
pub(crate) fn text(value: &Value) -> Option<String> {
    value.string().map(str::to_owned)
}

/// `value` as a state of activation.
fn active_state(value: &Value) -> Option<ActiveState> {
    value.string().and_then(ActiveState::read)
}

/// `value` as a load state.
fn load_state(value: &Value) -> Option<LoadState> {
    value.string().and_then(LoadState::read)
}

/// `value` as a list of texts, `as`.
fn strings(value: &Value) -> Option<Vec<String>> {
    value
        .array()?
        .items()
        .iter()
        .map(|item| item.string().map(str::to_owned))
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_app_id::AppId;
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use atomos_peer::unit::{Claim, Placement};
    use proptest::prelude::*;

    use super::{
        Activation, ActiveState, Installed, LoadState, Manager, NotGranted, NotInstalled, Unit,
        UnitPath, escaped, unescaped,
    };

    /// The text of the refused example in [`InstalledApp`]'s documentation,
    /// compiled here where the fields are in reach.
    mod forged {
        // twin: begin
        use atomos_app_id::AppId;

        use crate::unit::{Installed, InstalledApp};

        fn forged(app: AppId, unit: Installed) -> InstalledApp {
            InstalledApp { app, unit }
        }
        // twin: end

        /// The twin, called.
        pub(super) fn made(app: AppId, unit: Installed) -> InstalledApp {
            forged(app, unit)
        }
    }

    /// Settings' app ID, and its own unit's name.
    const SETTINGS: (&str, &str) = (
        "de.ts13.atomos.SystemSettings",
        "app-de.ts13.atomos.SystemSettings.service",
    );

    /// The claim a process in `unit`, directly in the apps' slice, makes
    /// by its unit's name: the one way a claim is made.
    fn claim(unit: &str) -> Option<Claim> {
        Placement {
            slices: vec!["app.slice".to_owned()],
            unit: unit.to_owned(),
        }
        .claim()
        .ok()
        .flatten()
    }

    /// The app ID `text`, which the test holds to be one.
    fn app(text: &str) -> AppId {
        text.parse().expect("an app's ID")
    }

    /// Verifies: R22.35. Technique: partition -- the app's own unit as the
    /// image installed it; a person's own unit file under the app's own
    /// unit's exact name; a drop-in of the person's on the installed unit;
    /// a transient unit of that name; the unit gone between the question
    /// and the answer; a description of another unit; a scope and an
    /// instance bearing the app's name, which make no claim. Oracle:
    /// specification -- the coordinator's brief oneinstalled and its
    /// ruling of 2026-12-27: an app's claim by its unit's name proves
    /// nothing alone; it is granted only where the manager's description
    /// of that unit is of a unit the image installed.
    #[test]
    fn an_app_s_claim_is_granted_only_where_its_unit_s_description_agrees() {
        let (id, unit) = SETTINGS;
        let settings = claim(unit).expect("Settings' own unit claims Settings");
        let image = described(unit, &format!("/usr/lib/systemd/user/{unit}"));
        let granted = image.granted(&settings);
        assert_eq!(
            granted
                .as_ref()
                .map(|own| (own.app().as_str(), own.unit().id())),
            Ok((id, unit))
        );
        let home = format!("/home/ada/.config/systemd/user/{unit}");
        let drop_in = format!("/run/user/1000/systemd/user.control/{unit}.d/50-hers.conf");
        for (description, why) in [
            (
                Unit {
                    fragment: home.clone(),
                    ..image.clone()
                },
                NotInstalled::Outside {
                    unit: unit.to_owned(),
                    path: home.clone(),
                },
            ),
            (
                Unit {
                    drop_ins: vec![drop_in.clone()],
                    ..image.clone()
                },
                NotInstalled::Outside {
                    unit: unit.to_owned(),
                    path: drop_in.clone(),
                },
            ),
            (
                Unit {
                    transient: true,
                    fragment: String::new(),
                    drop_ins: Vec::new(),
                    ..image.clone()
                },
                NotInstalled::Transient {
                    unit: unit.to_owned(),
                },
            ),
            (
                Unit {
                    load_state: LoadState::NotFound,
                    fragment: String::new(),
                    drop_ins: Vec::new(),
                    ..image.clone()
                },
                NotInstalled::NotLoaded {
                    unit: unit.to_owned(),
                    state: LoadState::NotFound,
                },
            ),
        ] {
            assert_eq!(
                description.granted(&settings),
                Err(NotGranted::NotInstalled {
                    app: app(id),
                    source: why,
                }),
                "{description:?}"
            );
        }
        // The app's own unit read from the system manager's directory: the
        // image's file, and no unit of the person's own manager the claim
        // was made in.
        assert_eq!(
            Unit {
                drop_ins: Vec::new(),
                ..described(unit, &format!("/usr/lib/systemd/system/{unit}"))
            }
            .granted(&settings),
            Err(NotGranted::Manager {
                app: app(id),
                manager: Manager::System,
            })
        );
        // The image's own description of another unit judges nothing of
        // this claim.
        let calculator = "app-org.gnome.Calculator.service";
        assert_eq!(
            described(calculator, &format!("/usr/lib/systemd/user/{calculator}"))
                .granted(&settings),
            Err(NotGranted::Described {
                app: app(id),
                unit: unit.to_owned(),
                described: calculator.to_owned(),
            })
        );
        // A scope or an instance bearing the app's name makes no claim to
        // be judged.
        for unit in [
            "app-de.ts13.atomos.SystemSettings-4711.scope",
            "app-de.ts13.atomos.SystemSettings@1.service",
        ] {
            assert_eq!(claim(unit), None, "{unit}");
        }
        // The refused example's twin makes what the grant makes.
        let made = granted.map(|own| forged::made(own.app().clone(), own.unit().clone()));
        assert_eq!(made, image.granted(&settings));
    }

    /// Verifies: R22.35, §5d rule 39. Technique: one case per refusal.
    /// Oracle: specification -- each says the app, the unit and why, its
    /// cause under it.
    #[test]
    fn a_claim_refused_says_the_app_and_why() {
        assert_eq!(
            atomos_error::said(&NotGranted::NotInstalled {
                app: app("org.x"),
                source: NotInstalled::Transient {
                    unit: "app-org.x.service".to_owned(),
                },
            }),
            "the app org.x's own unit by its name is not as the image installed it: the unit \
             app-org.x.service is transient: made at run time, not installed"
        );
        assert_eq!(
            NotGranted::Described {
                app: app("org.x"),
                unit: "app-org.x.service".to_owned(),
                described: "app-org.y.service".to_owned(),
            }
            .to_string(),
            "the app org.x claims the unit app-org.x.service, and the description is of \
             app-org.y.service"
        );
        assert_eq!(
            NotGranted::Manager {
                app: app("org.x"),
                manager: Manager::System,
            }
            .to_string(),
            "the app org.x's own unit is installed as the system manager's, not a person's own"
        );
    }

    /// The text of the refused example and of its twin, each as written:
    /// the lines of the one in [`InstalledApp`]'s documentation, the lines
    /// of the other between its marks.
    fn texts() -> (String, String) {
        let source = include_str!("unit.rs");
        let example: Vec<&str> = source
            .lines()
            .skip_while(|line| line.trim() != "/// ```compile_fail")
            .skip(1)
            .take_while(|line| line.trim() != "/// ```")
            .map(|line| {
                line.trim_start()
                    .strip_prefix("///")
                    .unwrap_or(line)
                    .trim_start()
            })
            .collect();
        let twin: Vec<&str> = source
            .lines()
            .skip_while(|line| line.trim() != "// twin: begin")
            .skip(1)
            .take_while(|line| line.trim() != "// twin: end")
            .map(str::trim_start)
            .collect();
        (
            example
                .join("\n")
                .replace("atomos_systemd_client::", "crate::"),
            twin.join("\n"),
        )
    }

    /// Verifies: R22.35. Technique: syntax -- the refused example against
    /// its twin. Oracle: the coordinator's ruling of 2026-12-27 (no type a
    /// caller could fill by hand, proven by a refused example with a
    /// compiling twin): the example the compiler refuses outside this
    /// crate is the text that compiles inside it, the private fields the
    /// one difference -- so it fails for them, never for a slip of its own.
    #[test]
    fn the_refused_proof_is_the_twin_that_compiles_where_its_fields_are_in_reach() {
        let (example, twin) = texts();
        assert_eq!(example, twin);
        assert_eq!(twin.lines().count(), 7);
    }

    /// The image's unit `id`, read from `fragment`, changed by one drop-in
    /// of the image's.
    fn described(id: &str, fragment: &str) -> Unit {
        Unit {
            id: id.to_owned(),
            load_state: LoadState::Loaded,
            active_state: ActiveState::Active,
            sub_state: "running".to_owned(),
            transient: false,
            fragment: fragment.to_owned(),
            drop_ins: vec!["/usr/lib/systemd/user/service.d/10-timeout-abort.conf".to_owned()],
        }
    }

    /// Verifies: R22.35. Technique: partition -- the unit the image
    /// installed, with and without a drop-in of its own; a person's own unit
    /// under Settings' exact name; a drop-in of the person's on the image's
    /// unit, in the home and in the runtime directory; a scope, and the
    /// image's name made transient. Oracle: specification --
    /// the rulebook: a unit as the image installed it is not transient, its
    /// file and every drop-in under `/usr`, which only root writes; each
    /// refusal names what refused it.
    #[test]
    fn a_unit_is_installed_only_as_the_image_wrote_it() {
        const SETTINGS: &str = "app-de.ts13.atomos.SystemSettings.service";
        let image = described(SETTINGS, &format!("/usr/lib/systemd/user/{SETTINGS}"));
        assert_eq!(image.installed().as_ref().map(Installed::id), Ok(SETTINGS));
        assert_eq!(
            Unit {
                drop_ins: Vec::new(),
                ..image.clone()
            }
            .installed()
            .map(|installed| installed.id().to_owned()),
            Ok(SETTINGS.to_owned())
        );
        let home = format!("/home/a/.config/systemd/user/{SETTINGS}");
        let drop_in = format!("/home/a/.config/systemd/user/{SETTINGS}.d/override.conf");
        let runtime = format!("/run/user/1000/systemd/user.control/{SETTINGS}.d/50-x.conf");
        for (unit, refused) in [
            // A person's own unit under Settings' exact name.
            (
                Unit {
                    fragment: home.clone(),
                    ..image.clone()
                },
                NotInstalled::Outside {
                    unit: SETTINGS.to_owned(),
                    path: home,
                },
            ),
            // A drop-in of the person's can set another ExecStart= on the
            // image's own unit file, from the home or the runtime directory.
            (
                Unit {
                    drop_ins: vec![image.drop_ins[0].clone(), drop_in.clone()],
                    ..image.clone()
                },
                NotInstalled::Outside {
                    unit: SETTINGS.to_owned(),
                    path: drop_in,
                },
            ),
            (
                Unit {
                    drop_ins: vec![runtime.clone()],
                    ..image.clone()
                },
                NotInstalled::Outside {
                    unit: SETTINGS.to_owned(),
                    path: runtime,
                },
            ),
            // The convention's scope a person makes with `systemd-run --user
            // --scope --slice=app.slice --unit=app-...-1`, and the image's
            // own name made transient.
            (
                Unit {
                    id: "app-de.ts13.atomos.SystemSettings-1.scope".to_owned(),
                    transient: true,
                    fragment: String::new(),
                    drop_ins: Vec::new(),
                    ..image.clone()
                },
                NotInstalled::Transient {
                    unit: "app-de.ts13.atomos.SystemSettings-1.scope".to_owned(),
                },
            ),
            (
                Unit {
                    transient: true,
                    ..image.clone()
                },
                NotInstalled::Transient {
                    unit: SETTINGS.to_owned(),
                },
            ),
        ] {
            assert_eq!(unit.installed(), Err(refused), "{unit:?}");
        }
    }

    /// Verifies: R22.35. Technique: partition -- an instance of a template
    /// the person wrote; a unit gone in between, which the manager
    /// describes as not found, of no file, and one the person masked; a file under no part of the
    /// image's tree, one that climbs or stays inside `/usr`, `/usr` itself,
    /// a path that is not absolute -- and the refusals' texts.
    /// Oracle: specification -- the rulebook's `/usr`, with no part that
    /// climbs or stays, and each refusal naming the file.
    #[test]
    fn a_file_outside_the_image_s_tree_is_refused_by_its_path() {
        const SETTINGS: &str = "app-de.ts13.atomos.SystemSettings.service";
        let image = described(SETTINGS, &format!("/usr/lib/systemd/user/{SETTINGS}"));
        let instance = "app-de.ts13.atomos.SystemSettings@1.service";
        for (unit, refused) in [
            // An instance of a template the person wrote: its template's
            // file is its fragment.
            (
                Unit {
                    id: instance.to_owned(),
                    fragment:
                        "/home/a/.config/systemd/user/app-de.ts13.atomos.SystemSettings@.service"
                            .to_owned(),
                    ..image.clone()
                },
                NotInstalled::Outside {
                    unit: instance.to_owned(),
                    path: "/home/a/.config/systemd/user/app-de.ts13.atomos.SystemSettings@.service"
                        .to_owned(),
                },
            ),
            // A unit gone in between, described as not found: of no file.
            (
                Unit {
                    load_state: LoadState::NotFound,
                    active_state: ActiveState::Inactive,
                    sub_state: "dead".to_owned(),
                    fragment: String::new(),
                    drop_ins: Vec::new(),
                    ..image.clone()
                },
                NotInstalled::NotLoaded {
                    unit: SETTINGS.to_owned(),
                    state: LoadState::NotFound,
                },
            ),
            // The image's unit masked by the person: linked to /dev/null.
            (
                Unit {
                    load_state: LoadState::Masked,
                    fragment: "/dev/null".to_owned(),
                    ..image.clone()
                },
                NotInstalled::NotLoaded {
                    unit: SETTINGS.to_owned(),
                    state: LoadState::Masked,
                },
            ),
        ] {
            assert_eq!(unit.installed(), Err(refused), "{unit:?}");
        }
        for fragment in [
            "/run/user/1000/systemd/transient/app-org.example.Maps.service",
            "/usr/../home/a/app-org.example.Maps.service",
            "/usr/./lib/app-org.example.Maps.service",
            "/usr//lib/app-org.example.Maps.service",
            "/usr/",
            "/usrlocal/lib/app-org.example.Maps.service",
            "/etc/systemd/user/app-org.example.Maps.service",
            "usr/lib/systemd/user/app-org.example.Maps.service",
        ] {
            let other = Unit {
                fragment: fragment.to_owned(),
                ..image.clone()
            };
            assert_eq!(
                other.installed(),
                Err(NotInstalled::Outside {
                    unit: SETTINGS.to_owned(),
                    path: fragment.to_owned(),
                }),
                "{fragment}"
            );
        }
        assert_eq!(
            NotInstalled::NotLoaded {
                unit: "a.service".to_owned(),
                state: LoadState::NotFound,
            }
            .to_string(),
            "the unit a.service is not-found, not loaded from a file"
        );
        assert_eq!(
            NotInstalled::Transient {
                unit: "a.service".to_owned()
            }
            .to_string(),
            "the unit a.service is transient: made at run time, not installed"
        );
        assert_eq!(
            NotInstalled::Outside {
                unit: "a.service".to_owned(),
                path: "/home/a/a.service".to_owned(),
            }
            .to_string(),
            "the unit a.service is read from \"/home/a/a.service\", not from under /usr"
        );
    }

    /// Verifies: R22.35, M22.2. Technique: partition -- a unit read from
    /// the system manager's directory, from a user manager's, from
    /// elsewhere in `/usr`, and a user manager's unit with a drop-in in the
    /// system manager's directory or elsewhere in `/usr`; the refusals'
    /// texts. Oracle: specification -- systemd.unit(5)'s unit load paths:
    /// the system manager reads the image's units from
    /// `/usr/lib/systemd/system`, a user manager from
    /// `/usr/lib/systemd/user`, neither from the other's; review finding 2
    /// of 2026-12-28: an `Installed` says which manager's unit it is.
    #[test]
    fn a_unit_is_its_manager_s_by_the_directory_its_file_lies_in() {
        let manager = |fragment: &str, drop_ins: &[&str]| {
            Unit {
                fragment: fragment.to_owned(),
                drop_ins: drop_ins.iter().map(|path| (*path).to_owned()).collect(),
                ..described("a.service", fragment)
            }
            .installed()
            .map(|installed| installed.manager())
        };
        assert_eq!(
            manager(
                "/usr/lib/systemd/system/a.service",
                &["/usr/lib/systemd/system/a.service.d/10-x.conf"]
            ),
            Ok(Manager::System)
        );
        assert_eq!(
            manager(
                "/usr/lib/systemd/user/a.service",
                &["/usr/lib/systemd/user/service.d/10-timeout-abort.conf"]
            ),
            Ok(Manager::User)
        );
        for elsewhere in [
            "/usr/share/systemd/user/a.service",
            "/usr/lib/systemd/a.service",
            "/usr/lib/systemd/users/a.service",
        ] {
            assert_eq!(
                manager(elsewhere, &[]),
                Err(NotInstalled::NoManager {
                    unit: "a.service".to_owned(),
                    path: elsewhere.to_owned(),
                }),
                "{elsewhere}"
            );
        }
        for astray in [
            "/usr/lib/systemd/system/a.service.d/10-x.conf",
            "/usr/share/a.conf",
        ] {
            assert_eq!(
                manager("/usr/lib/systemd/user/a.service", &[astray]),
                Err(NotInstalled::Astray {
                    unit: "a.service".to_owned(),
                    manager: Manager::User,
                    path: astray.to_owned(),
                }),
                "{astray}"
            );
        }
        assert_eq!(
            NotInstalled::NoManager {
                unit: "a.service".to_owned(),
                path: "/usr/share/a.service".to_owned(),
            }
            .to_string(),
            "the unit a.service is read from \"/usr/share/a.service\", from neither \
             /usr/lib/systemd/system nor /usr/lib/systemd/user"
        );
        assert_eq!(
            NotInstalled::Astray {
                unit: "a.service".to_owned(),
                manager: Manager::User,
                path: "/usr/share/a.conf".to_owned(),
            }
            .to_string(),
            "the unit a.service is the user manager's, and its drop-in \"/usr/share/a.conf\" is \
             not"
        );
        assert_eq!(
            Manager::ALL.map(|manager| (manager.to_string(), manager.directory())),
            [
                ("system".to_owned(), "/usr/lib/systemd/system/"),
                ("user".to_owned(), "/usr/lib/systemd/user/"),
            ]
        );
    }

    /// The class a file is drawn from: a manager's directory of the image's
    /// units, elsewhere in `/usr`, or outside the image's tree.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Class {
        /// In the manager's directory of the image's units.
        Of(Manager),
        /// Under `/usr`, in neither manager's directory.
        Elsewhere,
        /// Not under `/usr`, or not plainly so.
        Outside,
    }

    /// A file a unit may be described as read from, with the class it was
    /// drawn from: the image's unit file or drop-in of either manager; one
    /// elsewhere in `/usr`; the person's, the runtime directory's, one that
    /// climbs or stays inside `/usr`, `/usr` itself, a path that is not
    /// absolute, or none.
    fn any_file() -> impl Strategy<Value = (String, Class)> {
        let of = |manager: Manager| {
            let directory = manager.directory();
            let pattern = |rest: &str| {
                proptest::string::string_regex(&format!("{directory}{rest}")).expect("a pattern")
            };
            prop_oneof![
                pattern("[a-z][a-z0-9-]{0,10}\\.service"),
                pattern("[a-z]{1,4}\\.service\\.d/[a-z0-9-]{1,8}\\.conf"),
            ]
            .prop_map(move |path| (path, Class::Of(manager)))
        };
        let elsewhere = prop_oneof![
            "/usr/share/systemd/user/[a-z]{1,8}\\.service",
            "/usr/lib/systemd/[a-z]{1,3}/[a-z]{1,8}\\.service",
            "/usr/local/lib/systemd/system/[a-z]{1,8}\\.service",
        ]
        .prop_map(|path| (path, Class::Elsewhere));
        let other = prop_oneof![
            "/home/[a-z]{1,4}/\\.config/systemd/user/[a-z.-]{1,12}",
            "/run/user/[0-9]{1,4}/systemd/[a-z./-]{1,16}",
            "/usr/(\\.\\.|\\.)/[a-z]{1,8}",
            "/usr/[a-z]{1,4}/(\\.\\.|\\.)(/[a-z]{1,4})?",
            "/usr//[a-z]{1,4}",
            "/usr/?",
            "[a-z][a-z.]{0,10}",
            "",
        ]
        .prop_map(|path| (path, Class::Outside));
        prop_oneof![of(Manager::User), of(Manager::System), elsewhere, other]
    }

    /// What the one judgement says of a loaded unit `a.service`, not
    /// transient, read from `files` -- the fragment first --, by their
    /// classes alone: the first file outside the image's tree; else a
    /// fragment in neither manager's directory; else the first drop-in
    /// outside the fragment's manager's; else installed as that manager's.
    fn by_class(files: &[(String, Class)]) -> Result<Manager, NotInstalled> {
        let unit = "a.service".to_owned();
        if let Some((path, _)) = files.iter().find(|(_, class)| *class == Class::Outside) {
            return Err(NotInstalled::Outside {
                unit,
                path: path.clone(),
            });
        }
        let Class::Of(manager) = files[0].1 else {
            return Err(NotInstalled::NoManager {
                unit,
                path: files[0].0.clone(),
            });
        };
        match files[1..]
            .iter()
            .find(|(_, class)| *class != Class::Of(manager))
        {
            Some((path, _)) => Err(NotInstalled::Astray {
                unit,
                manager,
                path: path.clone(),
            }),
            None => Ok(manager),
        }
    }

    /// A unit interface's properties of a course: `job`, as the manager
    /// says it, and `invocation`.
    fn course(job: Value, invocation: Value) -> Array {
        Array::variant_dictionary([
            ("ActiveState".to_owned(), "active".into()),
            ("SubState".to_owned(), "running".into()),
            ("Job".to_owned(), job),
            ("InvocationID".to_owned(), invocation),
        ])
    }

    /// Job `number` at `path`, `(uo)`.
    fn job(number: u32, path: &str) -> Value {
        Value::Struct(vec![
            Value::Uint32(number),
            Value::ObjectPath(ObjectPath::read(path).expect("a path")),
        ])
    }

    #[test]
    fn a_course_is_read_from_its_four_properties_and_no_other_shape() {
        // Partition: a job queued and none (systemd's `(0, "/")`); a run
        // and none yet; and each property of another shape, or missing.
        let run = Value::Array(Array::of_bytes(&[7; 16]));
        assert_eq!(
            Activation::of(&course(
                job(9, "/org/freedesktop/systemd1/job/9"),
                run.clone()
            )),
            Some(Activation {
                active_state: ActiveState::Active,
                sub_state: "running".to_owned(),
                job: Some(9),
                invocation: vec![7; 16],
            })
        );
        let rest =
            Activation::of(&course(job(0, "/"), Value::Array(Array::of_bytes(&[])))).expect("read");
        assert_eq!((rest.job, rest.invocation), (None, Vec::new()));
        let texts = Value::Array(Array::new(Type::String, vec!["a".into()]).expect("as"));
        for (job, invocation) in [
            (Value::Uint32(9), run.clone()),
            (Value::Struct(vec![Value::Uint32(9)]), run.clone()),
            (
                Value::Struct(vec!["9".into(), Value::Uint32(9)]),
                run.clone(),
            ),
            (job(9, "/org/freedesktop/systemd1/job/9"), texts),
            (job(9, "/org/freedesktop/systemd1/job/9"), "run".into()),
        ] {
            assert_eq!(Activation::of(&course(job, invocation)), None);
        }
        let without = Array::variant_dictionary([
            ("ActiveState".to_owned(), "active".into()),
            ("SubState".to_owned(), "running".into()),
        ]);
        assert_eq!(Activation::of(&without), None);
        let unknown = Array::variant_dictionary([
            ("ActiveState".to_owned(), "awake".into()),
            ("SubState".to_owned(), "running".into()),
            ("Job".to_owned(), job(0, "/")),
            ("InvocationID".to_owned(), run),
        ]);
        assert_eq!(Activation::of(&unknown), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.35. Technique: property over any description, its
        /// files drawn from classes known to be a manager's directory of
        /// the image's, elsewhere in it, or outside it. Oracle: the classes
        /// ([`by_class`]) -- a unit not loaded refused before a transient
        /// one, and either before its files are judged.
        #[test]
        fn a_unit_is_installed_exactly_where_every_file_of_it_is_its_manager_s(
            loaded in proptest::bool::weighted(0.8),
            transient in proptest::bool::ANY,
            fragment in any_file(),
            drop_ins in proptest::collection::vec(any_file(), 0..4),
        ) {
            let files: Vec<(String, Class)> = std::iter::once(fragment).chain(drop_ins).collect();
            let unit = Unit {
                load_state: if loaded { LoadState::Loaded } else { LoadState::NotFound },
                transient,
                fragment: files[0].0.clone(),
                drop_ins: files[1..].iter().map(|(path, _)| path.clone()).collect(),
                ..described("a.service", "/usr/lib/systemd/user/a.service")
            };
            let expected = if !loaded {
                Err(NotInstalled::NotLoaded {
                    unit: "a.service".to_owned(),
                    state: LoadState::NotFound,
                })
            } else if transient {
                Err(NotInstalled::Transient { unit: "a.service".to_owned() })
            } else {
                by_class(&files)
            };
            prop_assert_eq!(
                unit.installed().map(|installed| (installed.id().to_owned(), installed.manager())),
                expected.map(|manager| ("a.service".to_owned(), manager)),
                "{:?}",
                files
            );
        }

        #[test]
        fn every_label_escaped_is_an_object_path_s_element_and_reads_back(
            label in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            // Partition: any bytes, every one of the 256 among them over
            // the runs; oracle: systemd's own rule -- only ASCII letters,
            // digits and `_` stay in an object path's element, and
            // `bus_label_unescape` gives the bytes back.
            let escaped = escaped(&label);
            prop_assert!(!escaped.is_empty());
            prop_assert!(escaped.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'));
            prop_assert_eq!(unescaped(&escaped), label);
        }

        #[test]
        fn every_name_s_object_names_it(name in any::<String>()) {
            let path = UnitPath::of(&name);
            prop_assert_eq!(UnitPath::read(path.as_ref()), Some(path.clone()));
            prop_assert_eq!(path.name(), Some(name));
        }
    }

    #[test]
    fn each_of_the_256_bytes_alone_is_escaped_unless_it_is_a_letter() {
        // Boundary: every byte as the first of a label, and again after a
        // letter, where a digit stands for itself.
        for byte in 0..=u8::MAX {
            let first = escaped(&[byte]);
            let later = escaped(&[b'a', byte]);
            if byte.is_ascii_alphabetic() {
                assert_eq!(first, char::from(byte).to_string());
            } else {
                assert_eq!(first, format!("_{byte:02x}"));
            }
            if byte.is_ascii_alphanumeric() {
                assert_eq!(later, format!("a{}", char::from(byte)));
            } else {
                assert_eq!(later, format!("a_{byte:02x}"));
            }
            assert_eq!(unescaped(&first), vec![byte]);
        }
    }

    #[test]
    fn a_label_is_read_back_as_systemd_reads_it() {
        // `bus_label_unescape`: a lone `_` the empty label, either case of
        // a digit, and an `_` that begins no escape -- too near the end, or
        // before what is no hexadecimal digit -- itself.
        assert_eq!(unescaped("_"), Vec::<u8>::new());
        assert_eq!(unescaped("_2E_2e"), b"..");
        assert_eq!(unescaped("a_"), b"a_");
        assert_eq!(unescaped("a_2"), b"a_2");
        assert_eq!(unescaped("_zz"), b"_zz");
        assert_eq!(unescaped("_2z_2e"), b"_2z.");
        assert_eq!(unescaped("_z2"), b"_z2");
    }
}
