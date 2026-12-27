// SPDX-License-Identifier: Apache-2.0

//! A unit as systemd's manager has it on the bus: its object, at its name
//! escaped as systemd escapes it; what the manager says of it ([`Unit`],
//! [`Listed`]); and the properties every unit has.

use std::fmt;

use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::{Array, Value};

use crate::call::{Call, Error, Property};
use crate::interface::{NAME, UNIT, UNITS};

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
            escaped.push_str(&hex::encode([byte]));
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
/// are: under `/usr`, which only root writes. A person writes their own
/// unit files and drop-ins (`~/.config/systemd/user`,
/// `$XDG_RUNTIME_DIR/systemd`), and a drop-in there could set another
/// `ExecStart=` on the image's unit.
pub const UNIT_FILES: &str = "/usr/";

impl Unit {
    /// Whether it is as the image installed it (rulebook R22.35): not
    /// transient, its file and every drop-in under [`UNIT_FILES`], with no
    /// part that climbs or stays -- the one judgement by which the Console
    /// and its host service hold each other's unit, and by which a
    /// person's grant to an app is remembered for the app's unit
    /// (`atomos_permissions::subject::Subject::app`, decision 0274). A
    /// transient unit is made at a call, under any name the caller picks,
    /// an app's among them; a unit read from a file the person wrote runs
    /// what the person wrote.
    #[must_use]
    pub fn installed(&self) -> bool {
        !self.transient
            && the_image_s(&self.fragment)
            && self.drop_ins.iter().all(|drop_in| the_image_s(drop_in))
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

/// The call that asks the unit at `unit` for what it is: every property of
/// its unit interface (`org.freedesktop.DBus.Properties.GetAll`), read
/// into a [`Unit`].
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn described(unit: &UnitPath) -> Result<Call<Unit>, Error> {
    let message = Message::method_call(unit.as_ref(), "GetAll")?
        .with_interface(PROPERTIES)?
        .with_destination(NAME)?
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

/// The call that asks the unit at `unit` where it is in its course of
/// runs: its unit interface's properties (`GetAll`), read into an
/// [`Activation`].
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn activation(unit: &UnitPath) -> Result<Call<Activation>, Error> {
    let message = Message::method_call(unit.as_ref(), "GetAll")?
        .with_interface(PROPERTIES)?
        .with_destination(NAME)?
        .with_body(vec![UNIT.into()])?;
    Ok(Call::new(message, "GetAll", |body| match body {
        [properties] => properties.array().and_then(Activation::of),
        _ => None,
    }))
}

/// The rule of the changes to the unit interface of the unit at `unit`,
/// sent by the manager: those of one unit alone, so that no other unit's
/// change wakes whoever listens ([`Activation::changed`]).
///
/// # Errors
///
/// [`Error::Rule`]: never, for a unit's object and the fixed names.
pub fn changes(unit: &UnitPath) -> Result<MatchRule, Error> {
    Ok(MatchRule::new()
        .kind(Kind::Signal)
        .sender(NAME)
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
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use proptest::prelude::*;

    use super::{Activation, ActiveState, LoadState, Unit, UnitPath, escaped, unescaped};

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

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// the rulebook: a unit as the image installed it is not transient, its
    /// file and every drop-in under `/usr`, which only root writes; the
    /// convention's scope a person makes with `systemd-run --user --scope
    /// --slice=app.slice --unit=app-org.example.Maps-1` is not installed.
    #[test]
    fn a_unit_is_installed_only_as_the_image_wrote_it() {
        let maps = described(
            "app-org.example.Maps.service",
            "/usr/lib/systemd/user/app-org.example.Maps.service",
        );
        assert!(maps.installed());
        assert!(
            Unit {
                drop_ins: Vec::new(),
                ..maps.clone()
            }
            .installed()
        );
        let scope = Unit {
            id: "app-org.example.Maps-1.scope".to_owned(),
            transient: true,
            fragment: String::new(),
            drop_ins: Vec::new(),
            ..maps.clone()
        };
        assert!(!scope.installed());
        assert!(
            !Unit {
                transient: true,
                ..maps.clone()
            }
            .installed()
        );
        for fragment in [
            "/home/a/.config/systemd/user/app-org.example.Maps.service",
            "/run/user/1000/systemd/transient/app-org.example.Maps.service",
            "/usr/../home/a/app-org.example.Maps.service",
            "/usr/./lib/app-org.example.Maps.service",
            "/usr//lib/app-org.example.Maps.service",
            "/usr/",
            "usr/lib/systemd/user/app-org.example.Maps.service",
            "",
        ] {
            let other = Unit {
                fragment: fragment.to_owned(),
                ..maps.clone()
            };
            assert!(!other.installed(), "{fragment}");
        }
        // A drop-in of the person's can set another ExecStart= on the
        // image's own unit file.
        let mut changed = maps;
        changed.drop_ins.push(
            "/home/a/.config/systemd/user/app-org.example.Maps.service.d/override.conf".to_owned(),
        );
        assert!(!changed.installed());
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
