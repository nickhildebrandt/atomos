// SPDX-License-Identifier: Apache-2.0

//! What BlueZ says of the machine's Bluetooth: its adapters, the devices
//! they know and the charge a device reports, as BlueZ's objects on the
//! system bus hold them ([BlueZ's D-Bus API], `org.bluez.Adapter1`,
//! `org.bluez.Device1`, `org.bluez.Battery1`).
//!
//! The whole is read once from BlueZ's object manager
//! (`GetManagedObjects`), and kept current by the three signals BlueZ
//! sends of a change: an object's interfaces added, removed, and a
//! property changed ([`Objects::changed`]). What is read is held to the
//! type BlueZ's API gives each property; a property this model does not
//! name is passed over, so that a newer BlueZ's additions break nothing.
//!
//! **A device's name is the device's to choose, and so an attacker's.**
//! A Bluetooth name is up to 248 bytes of UTF-8 the remote side sends
//! before any pairing; a name carrying right-to-left overrides or line
//! breaks can make a pairing dialog read as another device's. What a
//! person is shown is [`Device::label`]: the name without control,
//! format -- bidirectional overrides among them -- and line or paragraph
//! separator characters.
//!
//! [BlueZ's D-Bus API]: https://git.kernel.org/pub/scm/bluetooth/bluez.git/tree/doc

use std::collections::BTreeMap;

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::specified::{OBJECT_MANAGER, PROPERTIES};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

/// BlueZ's name on the system bus.
pub const BLUEZ: &str = "org.bluez";

/// An adapter's interface.
pub const ADAPTER: ReverseDomainName =
    ReverseDomainName::standard(Standard::BlueZ, "org.bluez.Adapter1");

/// A device's interface.
pub const DEVICE: ReverseDomainName =
    ReverseDomainName::standard(Standard::BlueZ, "org.bluez.Device1");

/// The interface of a device's charge.
pub const BATTERY: ReverseDomainName =
    ReverseDomainName::standard(Standard::BlueZ, "org.bluez.Battery1");

/// The most a Bluetooth name holds, in bytes (Core Specification, Vol 4,
/// Part E, 7.3.12): what a label is cut to, at a character's boundary.
const NAME_BYTES: usize = 248;

atomos_error::error! {
    /// Why what BlueZ said could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// A message whose body could not be read.
        #[error("BlueZ's message could not be read")]
        Message(#[from] atomos_dbus::message::Error),
        /// A message or a value of another shape than BlueZ's API gives it.
        #[error("BlueZ's {what} is not {expected}")]
        Shape {
            /// What was read.
            what: &'static str,
            /// The shape it should have.
            expected: &'static str,
        },
        /// A property of another type than BlueZ's API gives it.
        #[error("{property} of {interface} on {path} is not {expected}")]
        Property {
            /// The object.
            path: String,
            /// The interface.
            interface: ReverseDomainName,
            /// The property.
            property: &'static str,
            /// The type it should have.
            expected: &'static str,
        },
        /// An object without a property BlueZ always gives it.
        #[error("{interface} on {path} has no {property}")]
        Missing {
            /// The object.
            path: String,
            /// The interface.
            interface: ReverseDomainName,
            /// The property.
            property: &'static str,
        },
    }
}

/// A Bluetooth controller of the machine (`org.bluez.Adapter1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    /// Its object: `/org/bluez/hci0`.
    pub path: ObjectPath,
    /// Its public address, as BlueZ writes it: `00:1A:7D:DA:71:13`.
    pub address: String,
    /// The name the machine gives it.
    pub alias: String,
    /// Whether its radio is on.
    pub powered: bool,
    /// Whether other devices find it when they search.
    pub discoverable: bool,
    /// How long it stays discoverable once made so, in seconds.
    pub discoverable_timeout: u32,
    /// Whether it is searching for devices.
    pub discovering: bool,
}

/// A device an adapter knows (`org.bluez.Device1`): one it found while
/// searching, or one it is paired with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "BlueZ's own properties, each true or false apart from the others: a record of them"
)]
pub struct Device {
    /// Its object: `/org/bluez/hci0/dev_00_1A_7D_DA_71_13`.
    pub path: ObjectPath,
    /// The adapter that knows it.
    pub adapter: ObjectPath,
    /// Its address, as BlueZ writes it.
    pub address: String,
    /// The name it gave, if it gave one.
    pub name: Option<String>,
    /// Its name, or one the person gave it, or -- where it gave none --
    /// its address with dashes.
    pub alias: String,
    /// The freedesktop icon BlueZ names for its class or appearance:
    /// `audio-headset`, `input-keyboard`.
    pub icon: Option<String>,
    /// Whether the machine and it paired.
    pub paired: bool,
    /// Whether the pairing's keys are kept: a bond.
    pub bonded: bool,
    /// Whether it may connect without a question.
    pub trusted: bool,
    /// Whether it is refused whatever it asks.
    pub blocked: bool,
    /// Whether it is connected.
    pub connected: bool,
    /// The strength it was last heard at while searching, in dBm.
    pub rssi: Option<i16>,
    /// Its charge, in percent, where it reports one.
    pub battery: Option<u8>,
}

/// Every adapter and device BlueZ holds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Objects {
    /// The adapters, by their objects.
    pub adapters: BTreeMap<ObjectPath, Adapter>,
    /// The devices, by their objects.
    pub devices: BTreeMap<ObjectPath, Device>,
}

impl Device {
    /// The name a person is shown: the alias, without the characters
    /// [`shown`] leaves out -- which could make it read as another's, or
    /// as nothing -- and no longer than a Bluetooth name may be.
    ///
    /// An alias of nothing shown -- every character of it left out --
    /// is labelled by the device's address, so that no row is blank.
    #[must_use]
    pub fn label(&self) -> String {
        let label = shown_of(&self.alias);
        if label.trim().is_empty() {
            return shown_of(&self.address);
        }
        label
    }

    /// Whether it is worth a person's attention in a list: it is paired,
    /// or it gave a name. A device that gave none is a stranger's beacon
    /// far more often than something to pair with, and a list of
    /// addresses helps nobody choose.
    #[must_use]
    pub fn presentable(&self) -> bool {
        self.paired
            || self
                .name
                .as_deref()
                .is_some_and(|name| !shown_of(name).trim().is_empty())
    }
}

/// `text` as a label shows it: the characters [`shown`] keeps, cut to
/// [`NAME_BYTES`] at a character's boundary.
fn shown_of(text: &str) -> String {
    let mut label = String::new();
    for character in text.chars().filter(|character| shown(*character)) {
        if label.len() + character.len_utf8() > NAME_BYTES {
            break;
        }
        label.push(character);
    }
    label
}

/// Whether `character` is shown in a label: none of Unicode's control
/// characters (`Cc`), format characters (`Cf`: the bidirectional marks,
/// embeddings, overrides and isolates of UAX #9 among them, and the
/// zero-width and invisible ones that make two names look alike), or line
/// and paragraph separators (`Zl`, `Zp`), as Unicode 18.0 assigns them.
#[must_use]
pub const fn shown(character: char) -> bool {
    !character.is_control()
        && !matches!(
            character,
            '\u{00AD}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        )
}

impl Objects {
    /// What BlueZ's answer to `GetManagedObjects` holds: its body,
    /// `a{oa{sa{sv}}}`.
    ///
    /// # Errors
    ///
    /// [`Error`] where the answer or a property is not of the shape
    /// BlueZ's API gives it.
    pub fn of(answer: &Message) -> Result<Self, Error> {
        let mut objects = Self::default();
        let [managed] = answer.body()? else {
            return Err(Error::Shape {
                what: "answer to GetManagedObjects",
                expected: "one dictionary of objects",
            });
        };
        for (path, interfaces) in entries(managed, "dictionary of objects")? {
            let path = object(path, "object")?;
            objects.added(&path, interfaces)?;
        }
        Ok(objects)
    }

    /// The change `signal` says, made: an object's interfaces added or
    /// removed, or its properties changed. Whether anything this model
    /// holds changed; a signal of another kind changes nothing.
    ///
    /// # Errors
    ///
    /// [`Error`] where the signal or a property is not of the shape
    /// BlueZ's API gives it.
    pub fn changed(&mut self, signal: &Message) -> Result<bool, Error> {
        if signal.kind() != Kind::Signal {
            return Ok(false);
        }
        let of = |name: ReverseDomainName| signal.interface().is_some_and(|of| *of == name);
        let member = signal.member().map(ToString::to_string);
        match (member.as_deref(), signal.body()?) {
            (Some("InterfacesAdded"), [path, interfaces]) if of(OBJECT_MANAGER) => {
                let path = object(path, "added object")?;
                self.added(&path, interfaces)
            }
            (Some("InterfacesRemoved"), [path, interfaces]) if of(OBJECT_MANAGER) => {
                let path = object(path, "removed object")?;
                Ok(self.removed(&path, strings(interfaces, "removed interfaces")?))
            }
            (Some("PropertiesChanged"), [interface, changed, invalidated]) if of(PROPERTIES) => {
                // A signal always comes from an object (D-Bus
                // Specification, "Message Types").
                let path = signal.path().cloned().unwrap_or_else(ObjectPath::root);
                let interface = interface.string().ok_or(Error::Shape {
                    what: "interface whose properties changed",
                    expected: "a string",
                })?;
                let invalidated = strings(invalidated, "invalidated properties")?;
                self.properties(&path, interface, changed, &invalidated)
            }
            _ => Ok(false),
        }
    }

    /// The devices `adapter` knows, in the order of their objects.
    pub fn devices_of<'a>(&'a self, adapter: &'a ObjectPath) -> impl Iterator<Item = &'a Device> {
        self.devices
            .values()
            .filter(move |device| device.adapter == *adapter)
    }

    /// The interfaces of `path` added, each `a{sv}` of its properties:
    /// whether this model holds any of them.
    fn added(&mut self, path: &ObjectPath, interfaces: &Value) -> Result<bool, Error> {
        let interfaces = entries(interfaces, "dictionary of interfaces")?;
        let mut changed = false;
        for (interface, properties) in &interfaces {
            match held(interface.string()) {
                Some(ADAPTER) => {
                    let adapter = Adapter::read(path, properties)?;
                    self.adapters.insert(path.clone(), adapter);
                    changed = true;
                }
                Some(DEVICE) => {
                    let mut device = Device::read(path, properties)?;
                    // A charge kept across a device read again.
                    device.battery = self.devices.get(path).and_then(|known| known.battery);
                    self.devices.insert(path.clone(), device);
                    changed = true;
                }
                _ => {}
            }
        }
        // The charge after the device, whichever order the dictionary has.
        for (interface, properties) in &interfaces {
            if held(interface.string()) == Some(BATTERY) {
                changed |= self.properties(path, BATTERY.word(), properties, &[])?;
            }
        }
        Ok(changed)
    }

    /// `interfaces` of `path` removed: whether this model held any.
    fn removed(&mut self, path: &ObjectPath, interfaces: Vec<&str>) -> bool {
        let mut changed = false;
        for interface in interfaces {
            changed |= match held(Some(interface)) {
                Some(ADAPTER) => self.adapters.remove(path).is_some(),
                Some(DEVICE) => self.devices.remove(path).is_some(),
                Some(BATTERY) => self
                    .devices
                    .get_mut(path)
                    .and_then(|device| device.battery.take())
                    .is_some(),
                _ => false,
            };
        }
        changed
    }

    /// `changed` and `invalidated` properties of `interface` on `path`
    /// set: whether this model held the object.
    fn properties(
        &mut self,
        path: &ObjectPath,
        interface: &str,
        changed: &Value,
        invalidated: &[&str],
    ) -> Result<bool, Error> {
        let changed = entries(changed, "dictionary of properties")?;
        match held(Some(interface)) {
            Some(ADAPTER) => {
                let Some(adapter) = self.adapters.get_mut(path) else {
                    return Ok(false);
                };
                for (property, value) in changed {
                    adapter.set(property, value)?;
                }
                Ok(true)
            }
            Some(interface @ (DEVICE | BATTERY)) => {
                let Some(device) = self.devices.get_mut(path) else {
                    return Ok(false);
                };
                for property in invalidated {
                    device.unset(interface, property);
                }
                for (property, value) in changed {
                    device.set(interface, property, value)?;
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

impl Adapter {
    /// An adapter at `path` of `properties`, `a{sv}`.
    fn read(path: &ObjectPath, properties: &Value) -> Result<Self, Error> {
        let mut adapter = Self {
            path: path.clone(),
            address: String::new(),
            alias: String::new(),
            powered: false,
            discoverable: false,
            discoverable_timeout: 0,
            discovering: false,
        };
        for (property, value) in entries(properties, "dictionary of properties")? {
            adapter.set(property, value)?;
        }
        if adapter.address.is_empty() {
            return Err(missing(path, ADAPTER, "Address"));
        }
        Ok(adapter)
    }

    /// The property `property` set to `value`, a variant: one this model
    /// does not hold passed over.
    fn set(&mut self, property: &Value, value: &Value) -> Result<(), Error> {
        let property = property.string().unwrap_or_default();
        let at = Place {
            path: &self.path,
            interface: ADAPTER,
        };
        match property {
            "Address" => self.address = at.text("Address", value)?,
            "Alias" => self.alias = at.text("Alias", value)?,
            "Powered" => self.powered = at.truth("Powered", value)?,
            "Discoverable" => self.discoverable = at.truth("Discoverable", value)?,
            "DiscoverableTimeout" => {
                self.discoverable_timeout = at.number("DiscoverableTimeout", value)?;
            }
            "Discovering" => self.discovering = at.truth("Discovering", value)?,
            _ => {}
        }
        Ok(())
    }
}

impl Device {
    /// A device at `path` of `properties`, `a{sv}`.
    fn read(path: &ObjectPath, properties: &Value) -> Result<Self, Error> {
        let mut device = Self {
            path: path.clone(),
            adapter: ObjectPath::root(),
            address: String::new(),
            name: None,
            alias: String::new(),
            icon: None,
            paired: false,
            bonded: false,
            trusted: false,
            blocked: false,
            connected: false,
            rssi: None,
            battery: None,
        };
        let properties = entries(properties, "dictionary of properties")?;
        for (property, value) in &properties {
            device.set(DEVICE, property, value)?;
        }
        if device.address.is_empty() {
            return Err(missing(path, DEVICE, "Address"));
        }
        if !properties
            .iter()
            .any(|(property, _)| property.string() == Some("Adapter"))
        {
            return Err(missing(path, DEVICE, "Adapter"));
        }
        Ok(device)
    }

    /// The property `property` of `interface` set to `value`, a variant:
    /// one this model does not hold passed over.
    fn set(
        &mut self,
        interface: ReverseDomainName,
        property: &Value,
        value: &Value,
    ) -> Result<(), Error> {
        let property = property.string().unwrap_or_default();
        let at = Place {
            path: &self.path,
            interface,
        };
        match (interface, property) {
            (DEVICE, "Adapter") => self.adapter = at.object("Adapter", value)?,
            (DEVICE, "Address") => self.address = at.text("Address", value)?,
            (DEVICE, "Name") => self.name = Some(at.text("Name", value)?),
            (DEVICE, "Alias") => self.alias = at.text("Alias", value)?,
            (DEVICE, "Icon") => self.icon = Some(at.text("Icon", value)?),
            (DEVICE, "Paired") => self.paired = at.truth("Paired", value)?,
            (DEVICE, "Bonded") => self.bonded = at.truth("Bonded", value)?,
            (DEVICE, "Trusted") => self.trusted = at.truth("Trusted", value)?,
            (DEVICE, "Blocked") => self.blocked = at.truth("Blocked", value)?,
            (DEVICE, "Connected") => self.connected = at.truth("Connected", value)?,
            (DEVICE, "RSSI") => self.rssi = Some(at.strength("RSSI", value)?),
            (BATTERY, "Percentage") => self.battery = Some(at.byte("Percentage", value)?),
            _ => {}
        }
        Ok(())
    }

    /// The property `property` of `interface` gone, as BlueZ says of a
    /// strength no longer heard: one that may be absent made so.
    fn unset(&mut self, interface: ReverseDomainName, property: &str) {
        match (interface, property) {
            (DEVICE, "Name") => self.name = None,
            (DEVICE, "Icon") => self.icon = None,
            (DEVICE, "RSSI") => self.rssi = None,
            (BATTERY, "Percentage") => self.battery = None,
            _ => {}
        }
    }
}

/// The interface of an object a property is read for: what a wrong type
/// is said with.
struct Place<'a> {
    path: &'a ObjectPath,
    interface: ReverseDomainName,
}

impl Place<'_> {
    /// The value inside `value`'s variant, where it is `wanted`.
    fn inside<T>(
        &self,
        property: &'static str,
        value: &Value,
        expected: &'static str,
        wanted: impl FnOnce(&Value) -> Option<T>,
    ) -> Result<T, Error> {
        value
            .variant()
            .and_then(wanted)
            .ok_or_else(|| Error::Property {
                path: self.path.to_string(),
                interface: self.interface,
                property,
                expected,
            })
    }

    /// A `s`.
    fn text(&self, property: &'static str, value: &Value) -> Result<String, Error> {
        self.inside(property, value, "a string", |inner| {
            inner.string().map(str::to_owned)
        })
    }

    /// A `b`.
    fn truth(&self, property: &'static str, value: &Value) -> Result<bool, Error> {
        self.inside(property, value, "a boolean", Value::boolean)
    }

    /// A `u`.
    fn number(&self, property: &'static str, value: &Value) -> Result<u32, Error> {
        self.inside(property, value, "an unsigned 32-bit integer", Value::uint32)
    }

    /// An `o`.
    fn object(&self, property: &'static str, value: &Value) -> Result<ObjectPath, Error> {
        self.inside(property, value, "an object path", |inner| {
            inner.object_path().cloned()
        })
    }

    /// An `n`.
    fn strength(&self, property: &'static str, value: &Value) -> Result<i16, Error> {
        self.inside(
            property,
            value,
            "a signed 16-bit integer",
            |inner| match inner {
                Value::Int16(number) => Some(*number),
                _ => None,
            },
        )
    }

    /// A `y`.
    fn byte(&self, property: &'static str, value: &Value) -> Result<u8, Error> {
        self.inside(property, value, "a byte", |inner| match inner {
            Value::Byte(number) => Some(*number),
            _ => None,
        })
    }
}

/// The missing `property` of `interface` on `path`.
fn missing(path: &ObjectPath, interface: ReverseDomainName, property: &'static str) -> Error {
    Error::Missing {
        path: path.to_string(),
        interface,
        property,
    }
}

/// The interface of BlueZ's this model holds -- [`ADAPTER`], [`DEVICE`],
/// [`BATTERY`] -- that `text` names, where it names one.
fn held(text: Option<&str>) -> Option<ReverseDomainName> {
    let text = text?;
    [ADAPTER, DEVICE, BATTERY]
        .into_iter()
        .find(|name| *name == text)
}

/// The entries of a dictionary, `what`: each key and value.
fn entries<'a>(value: &'a Value, what: &'static str) -> Result<Vec<(&'a Value, &'a Value)>, Error> {
    let shape = || Error::Shape {
        what,
        expected: "a dictionary",
    };
    value
        .array()
        .ok_or_else(shape)?
        .items()
        .iter()
        .map(|item| match item {
            Value::DictEntry(entry) => Ok((&entry.0, &entry.1)),
            _ => Err(shape()),
        })
        .collect()
}

/// The texts of an `as`, `what`.
fn strings<'a>(value: &'a Value, what: &'static str) -> Result<Vec<&'a str>, Error> {
    value
        .array()
        .map(Array::items)
        .and_then(|items| items.iter().map(Value::string).collect())
        .ok_or(Error::Shape {
            what,
            expected: "an array of strings",
        })
}

/// The object path `value` is, `what`.
fn object(value: &Value, what: &'static str) -> Result<ObjectPath, Error> {
    value.object_path().cloned().ok_or(Error::Shape {
        what,
        expected: "an object path",
    })
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Message;
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::{ReverseDomainName, Standard};

    use super::{ADAPTER, BATTERY, DEVICE, Device, Error, OBJECT_MANAGER, Objects, PROPERTIES};

    const HCI0: &str = "/org/bluez/hci0";

    /// An interface of BlueZ's this model does not hold.
    const MEDIA_CONTROL: ReverseDomainName =
        ReverseDomainName::standard(Standard::BlueZ, "org.bluez.MediaControl1");
    const HEADSET: &str = "/org/bluez/hci0/dev_00_1A_7D_DA_71_13";

    fn path(text: &str) -> ObjectPath {
        ObjectPath::read(text).expect("a path")
    }

    /// An `a{sv}` of `properties`.
    fn properties(properties: Vec<(&str, Value)>) -> Value {
        Array::dictionary(
            Type::String,
            Type::Variant,
            properties
                .into_iter()
                .map(|(name, value)| (Value::from(name), Value::Variant(Box::new(value))))
                .collect(),
        )
        .expect("a dictionary")
        .into()
    }

    /// An `a{sa{sv}}` of `interfaces`.
    fn interfaces(interfaces: Vec<(&str, Value)>) -> Value {
        Array::dictionary(
            Type::String,
            Type::Array(Box::new(Type::DictEntry(
                Box::new(Type::String),
                Box::new(Type::Variant),
            ))),
            interfaces
                .into_iter()
                .map(|(name, value)| (Value::from(name), value))
                .collect(),
        )
        .expect("a dictionary")
        .into()
    }

    fn adapter() -> Value {
        properties(adapter_properties())
    }

    fn adapter_properties() -> Vec<(&'static str, Value)> {
        vec![
            ("Address", Value::from("00:1A:7D:DA:71:00")),
            ("Alias", Value::from("laptop")),
            ("Powered", Value::from(true)),
            ("Discoverable", Value::from(false)),
            ("DiscoverableTimeout", Value::from(120_u32)),
            ("Discovering", Value::from(false)),
            ("Roles", Value::from("a property this model does not hold")),
        ]
    }

    fn headset() -> Value {
        properties(headset_properties())
    }

    fn headset_properties() -> Vec<(&'static str, Value)> {
        vec![
            ("Adapter", Value::ObjectPath(path(HCI0))),
            ("Address", Value::from("00:1A:7D:DA:71:13")),
            ("Name", Value::from("Headset")),
            ("Alias", Value::from("Headset")),
            ("Icon", Value::from("audio-headset")),
            ("Paired", Value::from(true)),
            ("Bonded", Value::from(true)),
            ("Trusted", Value::from(true)),
            ("Blocked", Value::from(false)),
            ("Connected", Value::from(false)),
            ("RSSI", Value::Int16(-60)),
            (
                "Modalias",
                Value::from("a property this model does not hold"),
            ),
        ]
    }

    /// The answer to `GetManagedObjects` holding `objects`.
    fn managed(objects: Vec<(&str, Value)>) -> Message {
        let dictionary = Array::dictionary(
            Type::ObjectPath,
            Type::Array(Box::new(Type::DictEntry(
                Box::new(Type::String),
                Box::new(Type::Array(Box::new(Type::DictEntry(
                    Box::new(Type::String),
                    Box::new(Type::Variant),
                )))),
            ))),
            objects
                .into_iter()
                .map(|(at, interfaces)| (Value::ObjectPath(path(at)), interfaces))
                .collect(),
        )
        .expect("a dictionary");
        body(vec![dictionary.into()])
    }

    fn body(values: Vec<Value>) -> Message {
        Message::signal("/", OBJECT_MANAGER, "Answer")
            .and_then(|message| message.with_body(values))
            .expect("a message")
    }

    fn signal(at: &str, interface: ReverseDomainName, member: &str, values: Vec<Value>) -> Message {
        Message::signal(at, interface, member)
            .and_then(|message| message.with_body(values))
            .expect("a signal")
    }

    fn strings(texts: &[&str]) -> Value {
        Array::new(
            Type::String,
            texts.iter().map(|text| Value::from(*text)).collect(),
        )
        .expect("an array")
        .into()
    }

    fn machine() -> Objects {
        Objects::of(&managed(vec![
            (
                "/org/bluez",
                interfaces(vec![("org.bluez.AgentManager1", properties(Vec::new()))]),
            ),
            (HCI0, interfaces(vec![(ADAPTER.word(), adapter())])),
            (
                HEADSET,
                interfaces(vec![
                    (
                        BATTERY.word(),
                        properties(vec![
                            ("Percentage", Value::Byte(80)),
                            ("Source", Value::from("a property this model does not hold")),
                        ]),
                    ),
                    (DEVICE.word(), headset()),
                ]),
            ),
        ]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn the_adapters_and_devices_bluez_holds_are_read_with_their_charge() {
        let objects = machine();
        let adapter = &objects.adapters[&path(HCI0)];
        assert_eq!(adapter.address, "00:1A:7D:DA:71:00");
        assert_eq!(adapter.alias, "laptop");
        assert!(adapter.powered && !adapter.discoverable && !adapter.discovering);
        assert_eq!(adapter.discoverable_timeout, 120);
        let device = &objects.devices[&path(HEADSET)];
        assert_eq!(device.adapter, path(HCI0));
        assert_eq!(device.name.as_deref(), Some("Headset"));
        assert_eq!(device.icon.as_deref(), Some("audio-headset"));
        assert!(device.paired && device.bonded && device.trusted);
        assert!(!device.blocked && !device.connected);
        assert_eq!(device.rssi, Some(-60));
        // The charge, though its interface came before the device's.
        assert_eq!(device.battery, Some(80));
        assert_eq!(objects.devices_of(&path(HCI0)).count(), 1);
        assert_eq!(objects.devices_of(&path("/org/bluez/hci1")).count(), 0);
    }

    #[test]
    fn an_object_without_a_property_bluez_always_gives_is_refused() {
        let without = |interface: ReverseDomainName, all: Vec<(&str, Value)>, left_out: &str| {
            let kept = all
                .into_iter()
                .filter(|(name, _)| *name != left_out)
                .collect();
            Objects::of(&managed(vec![(
                HEADSET,
                interfaces(vec![(interface.word(), properties(kept))]),
            )]))
            .expect_err("refused")
        };
        for (interface, all, left_out) in [
            (ADAPTER, adapter_properties(), "Address"),
            (DEVICE, headset_properties(), "Address"),
            (DEVICE, headset_properties(), "Adapter"),
        ] {
            let error = without(interface, all, left_out);
            assert!(
                matches!(&error, Error::Missing { property, .. } if *property == left_out),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(
                error.to_string(),
                format!("{interface} on {HEADSET} has no {left_out}")
            );
        }
    }

    #[test]
    fn a_property_of_another_type_than_bluez_gives_it_is_refused_by_its_name() {
        for (interface, property, value, expected) in [
            (ADAPTER, "Powered", Value::from("yes"), "a boolean"),
            (
                ADAPTER,
                "DiscoverableTimeout",
                Value::from(true),
                "an unsigned 32-bit integer",
            ),
            (ADAPTER, "Alias", Value::from(1_u32), "a string"),
            (DEVICE, "Adapter", Value::from("hci0"), "an object path"),
            (
                DEVICE,
                "RSSI",
                Value::from(1_u32),
                "a signed 16-bit integer",
            ),
            (BATTERY, "Percentage", Value::from(1_u32), "a byte"),
        ] {
            let mut objects = machine();
            let changed = signal(
                if interface == ADAPTER { HCI0 } else { HEADSET },
                PROPERTIES,
                "PropertiesChanged",
                vec![
                    Value::from(interface.word()),
                    properties(vec![(property, value)]),
                    strings(&[]),
                ],
            );
            let error = objects.changed(&changed).expect_err("refused");
            assert!(
                error.to_string().ends_with(&format!("is not {expected}")),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                error
                    .to_string()
                    .starts_with(&format!("{property} of {interface}"))
            );
        }
    }

    #[test]
    fn an_answer_of_another_shape_than_get_managed_objects_is_refused() {
        let not_a_dictionary = strings(&["a"]);
        for message in [
            body(Vec::new()),
            body(vec![Value::from(1_u32)]),
            body(vec![not_a_dictionary]),
            body(vec![
                Array::dictionary(
                    Type::String,
                    Type::String,
                    vec![(Value::from("/not/a/path"), Value::from("x"))],
                )
                .expect("a dictionary")
                .into(),
            ]),
        ] {
            let error = Objects::of(&message).expect_err("refused");
            assert!(
                matches!(error, Error::Shape { .. }),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                error.to_string().starts_with("BlueZ's "),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn interfaces_added_and_removed_change_what_is_held() {
        let mut objects = machine();
        let keyboard = "/org/bluez/hci0/dev_00_1A_7D_DA_71_14";
        let properties_of = properties(vec![
            ("Adapter", Value::ObjectPath(path(HCI0))),
            ("Address", Value::from("00:1A:7D:DA:71:14")),
            ("Alias", Value::from("00-1A-7D-DA-71-14")),
        ]);
        let added = signal(
            "/",
            OBJECT_MANAGER,
            "InterfacesAdded",
            vec![
                Value::ObjectPath(path(keyboard)),
                interfaces(vec![(DEVICE.word(), properties_of)]),
            ],
        );
        assert!(objects.changed(&added).expect("read"));
        assert!(!objects.devices[&path(keyboard)].presentable());
        // An interface this model does not hold changes nothing.
        let media = signal(
            "/",
            OBJECT_MANAGER,
            "InterfacesAdded",
            vec![
                Value::ObjectPath(path(keyboard)),
                interfaces(vec![(MEDIA_CONTROL.word(), properties(Vec::new()))]),
            ],
        );
        assert!(!objects.changed(&media).expect("read"));
        let removed = |at: &str, gone: &[ReverseDomainName]| {
            let gone: Vec<&str> = gone.iter().map(|name| name.word()).collect();
            signal(
                "/",
                OBJECT_MANAGER,
                "InterfacesRemoved",
                vec![Value::ObjectPath(path(at)), strings(&gone)],
            )
        };
        assert!(
            objects
                .changed(&removed(HEADSET, &[BATTERY]))
                .expect("read")
        );
        assert_eq!(objects.devices[&path(HEADSET)].battery, None);
        assert!(
            !objects
                .changed(&removed(HEADSET, &[BATTERY]))
                .expect("read")
        );
        assert!(
            !objects
                .changed(&removed(HEADSET, &[MEDIA_CONTROL]))
                .expect("read")
        );
        assert!(
            objects
                .changed(&removed(keyboard, &[DEVICE]))
                .expect("read")
        );
        assert!(objects.changed(&removed(HCI0, &[ADAPTER])).expect("read"));
        assert!(objects.adapters.is_empty());
        assert!(!objects.changed(&removed(HCI0, &[ADAPTER])).expect("read"));
        let malformed = signal(
            "/",
            OBJECT_MANAGER,
            "InterfacesRemoved",
            vec![Value::ObjectPath(path(HEADSET)), Value::from(1_u32)],
        );
        assert!(matches!(
            objects.changed(&malformed),
            Err(Error::Shape { .. })
        ));
        let pathless = signal(
            "/",
            OBJECT_MANAGER,
            "InterfacesAdded",
            vec![Value::from("no path"), interfaces(Vec::new())],
        );
        assert!(matches!(
            objects.changed(&pathless),
            Err(Error::Shape { .. })
        ));
    }

    #[test]
    fn properties_changed_and_invalidated_are_followed() {
        let mut objects = machine();
        let changed =
            |at: &str, interface: ReverseDomainName, set: Vec<(&str, Value)>, gone: &[&str]| {
                signal(
                    at,
                    PROPERTIES,
                    "PropertiesChanged",
                    vec![
                        Value::from(interface.word()),
                        properties(set),
                        strings(gone),
                    ],
                )
            };
        assert!(
            objects
                .changed(&changed(
                    HCI0,
                    ADAPTER,
                    vec![("Discovering", Value::from(true))],
                    &[]
                ))
                .expect("read")
        );
        assert!(objects.adapters[&path(HCI0)].discovering);
        assert!(
            objects
                .changed(&changed(
                    HEADSET,
                    DEVICE,
                    vec![("Connected", Value::from(true))],
                    &["RSSI", "Name", "Icon", "Modalias"],
                ))
                .expect("read")
        );
        let device = &objects.devices[&path(HEADSET)];
        assert!(device.connected);
        assert_eq!(
            (device.rssi, device.name.as_deref(), device.icon.as_deref()),
            (None, None, None)
        );
        assert!(
            objects
                .changed(&changed(
                    HEADSET,
                    BATTERY,
                    vec![("Percentage", Value::Byte(5))],
                    &[]
                ))
                .expect("read")
        );
        assert_eq!(objects.devices[&path(HEADSET)].battery, Some(5));
        assert!(
            objects
                .changed(&changed(HEADSET, BATTERY, Vec::new(), &["Percentage"]))
                .expect("read")
        );
        assert_eq!(objects.devices[&path(HEADSET)].battery, None);
        // Of an object or an interface not held: nothing.
        let elsewhere = "/org/bluez/hci0/dev_00_00_00_00_00_00";
        for message in [
            changed(
                elsewhere,
                DEVICE,
                vec![("Connected", Value::from(true))],
                &[],
            ),
            changed("/org/bluez/hci9", ADAPTER, Vec::new(), &[]),
            changed(HEADSET, MEDIA_CONTROL, Vec::new(), &[]),
            signal(HEADSET, PROPERTIES, "PropertiesChanged", Vec::new()),
            signal(
                HEADSET,
                ReverseDomainName::standard(Standard::BlueZ, "org.bluez.Other1"),
                "Changed",
                Vec::new(),
            ),
            Message::method_call(HEADSET, "Connect").expect("a call"),
        ] {
            assert!(!objects.changed(&message).expect("read"));
        }
        for broken in [
            signal(
                HEADSET,
                PROPERTIES,
                "PropertiesChanged",
                vec![Value::from(1_u32), properties(Vec::new()), strings(&[])],
            ),
            signal(
                HEADSET,
                PROPERTIES,
                "PropertiesChanged",
                vec![
                    Value::from(DEVICE.word()),
                    properties(Vec::new()),
                    Value::from(1_u32),
                ],
            ),
        ] {
            assert!(matches!(objects.changed(&broken), Err(Error::Shape { .. })));
        }
    }

    fn named(alias: &str, name: Option<&str>, paired: bool) -> Device {
        Device {
            path: path(HEADSET),
            adapter: path(HCI0),
            address: "00:1A:7D:DA:71:13".to_owned(),
            name: name.map(str::to_owned),
            alias: alias.to_owned(),
            icon: None,
            paired,
            bonded: paired,
            trusted: paired,
            blocked: false,
            connected: false,
            rssi: None,
            battery: None,
        }
    }

    #[test]
    fn a_label_drops_what_could_make_a_name_read_as_another_s() {
        // A right-to-left override that turns "draobyek" around, a line
        // break that pushes text out of the dialog, and the marks.
        let spoofed = named(
            "Key\u{202E}draobyek\u{202C}\n\u{200F}\u{2066}\u{061C}x\u{7}\u{200B}\u{2028}\u{FEFF}\u{E0041}\u{AD}",
            None,
            false,
        );
        assert_eq!(spoofed.label(), "Keydraobyekx");
        // Cut at 248 bytes, between characters.
        let long = named(&"\u{e9}".repeat(200), None, false);
        assert_eq!(long.label().len(), 248);
        assert_eq!(long.label(), "\u{e9}".repeat(124));
    }

    #[test]
    fn a_device_is_presentable_when_paired_or_named() {
        assert!(named("Headset", Some("Headset"), false).presentable());
        assert!(named("00-1A-7D-DA-71-13", None, true).presentable());
        assert!(!named("00-1A-7D-DA-71-13", None, false).presentable());
        assert!(!named(" ", Some(" "), false).presentable());
        assert!(!named("\u{200B}", Some("\u{200B}\u{2029}"), false).presentable());
        // Paired, and named by nothing shown: labelled by its address.
        assert_eq!(
            named("\u{202E}\u{200B} ", None, true).label(),
            "00:1A:7D:DA:71:13"
        );
    }
}
