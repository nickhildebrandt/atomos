// SPDX-License-Identifier: Apache-2.0

//! A unit as systemd's manager has it on the bus: its object, at its name
//! escaped as systemd escapes it; what the manager says of it ([`Unit`],
//! [`Listed`]); and the properties every unit has.

use std::fmt;

use atomos_dbus::connection::PROPERTIES;
use atomos_dbus::message::Message;
use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::Value;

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
    use proptest::prelude::*;

    use super::{UnitPath, escaped, unescaped};

    proptest! {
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
