// SPDX-License-Identifier: Apache-2.0

//! `de.ts13.atomos.SettingsDaemon.Sound` at
//! `/de/ts13/atomos/SettingsDaemon/Sound` ([`DESCRIBED`]): what the sound
//! server says of each direction, for the shell's quick settings, the
//! volume keys and Settings, as gnome-shell's `status/volume.js` shows it.
//! For each direction, `Output` and `Input` ([`Direction`]):
//!
//! - **`<direction>Volume`** (`i`, read and write): the default device's
//!   level in percent, -1 where there is no default device; written, the
//!   level is set, nought muting the device and any other level unmuting
//!   it, as gnome-shell's `StreamSlider._sliderChanged` does.
//! - **`<direction>Muted`** (`b`, read and write): whether it is muted;
//!   unmuting a silent device raises it a quarter of the way first, as its
//!   icon does.
//! - **`<direction>`** (`s`, read and write): the default device's name,
//!   empty where there is none; written, the device named becomes the
//!   direction's default.
//! - **`<direction>s`** (`a(ss)`, read): the devices to choose from, each
//!   its name and its description, in the server's order.
//!
//! And **`OutputHeadphones`** (`b`, read), whether the default output is
//! headphones, and **`Recording`** (`b`, read), whether an application
//! records. A write that cannot be made is refused by
//! [`NO_SOUND_SERVER`], [`NO_DEVICE`] or [`UNKNOWN_DEVICE`]; every change
//! is announced by `PropertiesChanged` before the write is answered.

use atomos_dbus::description::{Access, Interface, Property};
use atomos_dbus::message::{self, Message};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;

use crate::{Malformed, dictionary, get_all_of, percent, published, set_of, values};

/// The object.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("SettingsDaemon", "Sound");

/// Its interface.
pub const INTERFACE: ReverseDomainName = atomos_namespace::name!("SettingsDaemon", "Sound");

/// The error a write is refused with where no sound server is reached.
pub const NO_SOUND_SERVER: ReverseDomainName =
    atomos_namespace::name!("SettingsDaemon", "Error", "NoSoundServer");

/// The error a write is refused with where its direction has no default
/// device.
pub const NO_DEVICE: ReverseDomainName =
    atomos_namespace::name!("SettingsDaemon", "Error", "NoDevice");

/// The error a device chosen is refused with where the server lists none
/// of its name.
pub const UNKNOWN_DEVICE: ReverseDomainName =
    atomos_namespace::name!("SettingsDaemon", "Error", "UnknownDevice");

/// `OutputVolume`.
pub const OUTPUT_VOLUME: Property = Property::new("OutputVolume", "i", Access::ReadWrite);

/// `OutputMuted`.
pub const OUTPUT_MUTED: Property = Property::new("OutputMuted", "b", Access::ReadWrite);

/// `Output`.
pub const OUTPUT: Property = Property::new("Output", "s", Access::ReadWrite);

/// `Outputs`.
pub const OUTPUTS: Property = Property::new("Outputs", "a(ss)", Access::Read);

/// `OutputHeadphones`.
pub const OUTPUT_HEADPHONES: Property = Property::new("OutputHeadphones", "b", Access::Read);

/// `InputVolume`.
pub const INPUT_VOLUME: Property = Property::new("InputVolume", "i", Access::ReadWrite);

/// `InputMuted`.
pub const INPUT_MUTED: Property = Property::new("InputMuted", "b", Access::ReadWrite);

/// `Input`.
pub const INPUT: Property = Property::new("Input", "s", Access::ReadWrite);

/// `Inputs`.
pub const INPUTS: Property = Property::new("Inputs", "a(ss)", Access::Read);

/// `Recording`.
pub const RECORDING: Property = Property::new("Recording", "b", Access::Read);

/// Every property, in the description's order.
pub const PROPERTIES: [&Property; 10] = [
    &OUTPUT_VOLUME,
    &OUTPUT_MUTED,
    &OUTPUT,
    &OUTPUTS,
    &OUTPUT_HEADPHONES,
    &INPUT_VOLUME,
    &INPUT_MUTED,
    &INPUT,
    &INPUTS,
    &RECORDING,
];

/// The interface, as the daemon serves it.
pub const DESCRIBED: Interface = Interface::new(
    INTERFACE,
    &[],
    &[],
    &[
        OUTPUT_VOLUME,
        OUTPUT_MUTED,
        OUTPUT,
        OUTPUTS,
        OUTPUT_HEADPHONES,
        INPUT_VOLUME,
        INPUT_MUTED,
        INPUT,
        INPUTS,
        RECORDING,
    ],
);

/// A direction of the sound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// What is played: the sinks.
    Output,
    /// What is recorded: the sources.
    Input,
}

impl Direction {
    /// Both, the output first.
    pub const ALL: [Self; 2] = [Self::Output, Self::Input];

    /// The word its properties' names begin with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Output => "Output",
            Self::Input => "Input",
        }
    }

    /// Its level's property.
    #[must_use]
    pub const fn volume(self) -> &'static Property {
        match self {
            Self::Output => &OUTPUT_VOLUME,
            Self::Input => &INPUT_VOLUME,
        }
    }

    /// Its muting's property.
    #[must_use]
    pub const fn muted(self) -> &'static Property {
        match self {
            Self::Output => &OUTPUT_MUTED,
            Self::Input => &INPUT_MUTED,
        }
    }

    /// Its default device's property.
    #[must_use]
    pub const fn device(self) -> &'static Property {
        match self {
            Self::Output => &OUTPUT,
            Self::Input => &INPUT,
        }
    }

    /// Its devices' property.
    #[must_use]
    pub const fn devices(self) -> &'static Property {
        match self {
            Self::Output => &OUTPUTS,
            Self::Input => &INPUTS,
        }
    }
}

/// What the object shows of a direction: its default device.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Side {
    /// The default device's level in percent; none where there is no
    /// default device, or no server.
    pub volume: Option<u8>,
    /// Whether the default device is muted.
    pub muted: bool,
    /// The default device's name; empty where there is none.
    pub device: String,
    /// The devices to choose from, each its name and its description, in
    /// the server's order.
    pub devices: Vec<(String, String)>,
}

/// What the object publishes: its properties' values, as one record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sound {
    /// The output.
    pub output: Side,
    /// The input.
    pub input: Side,
    /// Whether the default output is headphones.
    pub headphones: bool,
    /// Whether an application records.
    pub recording: bool,
}

impl Sound {
    /// The side of `direction`.
    #[must_use]
    pub const fn side(&self, direction: Direction) -> &Side {
        match direction {
            Direction::Output => &self.output,
            Direction::Input => &self.input,
        }
    }

    /// Each property with its value, in the description's order.
    #[must_use]
    pub fn values(&self) -> [(&'static Property, Value); 10] {
        let [output, input] = Direction::ALL.map(|direction| {
            let side = self.side(direction);
            (
                Value::Int32(published(side.volume)),
                Value::from(side.muted),
                Value::from(side.device.as_str()),
                Value::from(listed(&side.devices)),
            )
        });
        [
            (&OUTPUT_VOLUME, output.0),
            (&OUTPUT_MUTED, output.1),
            (&OUTPUT, output.2),
            (&OUTPUTS, output.3),
            (&OUTPUT_HEADPHONES, self.headphones.into()),
            (&INPUT_VOLUME, input.0),
            (&INPUT_MUTED, input.1),
            (&INPUT, input.2),
            (&INPUTS, input.3),
            (&RECORDING, self.recording.into()),
        ]
    }

    /// The value of `property`, where it is one of the interface's.
    #[must_use]
    pub fn value(&self, property: &Property) -> Option<Value> {
        self.values()
            .into_iter()
            .find_map(|(described, value)| (described == property).then_some(value))
    }

    /// Every value, as `GetAll` answers them (`a{sv}`).
    #[must_use]
    pub fn all(&self) -> Array {
        dictionary(self.values())
    }

    /// Each property whose value differs from `before`'s, with its value
    /// now, in the description's order: what a `PropertiesChanged`
    /// announces.
    #[must_use]
    pub fn changed_from(&self, before: &Self) -> Vec<(&'static Property, Value)> {
        self.values()
            .into_iter()
            .zip(before.values())
            .filter(|((_, now), (_, was))| now != was)
            .map(|(now, _)| now)
            .collect()
    }

    /// What `dictionary` (`a{sv}`) says, over `self`: each property it
    /// names taken from it, the rest kept.
    ///
    /// # Errors
    ///
    /// [`Malformed::Property`] for a value of another type than its
    /// property's.
    pub fn with(mut self, dictionary: &Array) -> Result<Self, Malformed> {
        let found = values(dictionary, &PROPERTIES)?;
        let [
            output_volume,
            output_muted,
            output,
            outputs,
            headphones,
            input_volume,
            input_muted,
            input,
            inputs,
            recording,
        ] = found;
        for (side, (volume, muted, device, devices)) in [
            (
                &mut self.output,
                (output_volume, output_muted, output, outputs),
            ),
            (&mut self.input, (input_volume, input_muted, input, inputs)),
        ] {
            if let Some(value) = volume.and_then(Value::int32) {
                side.volume = percent(value);
            }
            if let Some(value) = muted.and_then(Value::boolean) {
                side.muted = value;
            }
            if let Some(name) = device.and_then(Value::string) {
                name.clone_into(&mut side.device);
            }
            if let Some(listed) = devices.and_then(Value::array) {
                side.devices = listed
                    .items()
                    .iter()
                    // Each of `(ss)`, as `values` held the list to its type.
                    .filter_map(|pair| {
                        let fields = pair.fields()?;
                        let name = fields.first()?.string()?;
                        let description = fields.get(1)?.string()?;
                        Some((name.to_owned(), description.to_owned()))
                    })
                    .collect();
            }
        }
        if let Some(value) = headphones.and_then(Value::boolean) {
            self.headphones = value;
        }
        if let Some(value) = recording.and_then(Value::boolean) {
            self.recording = value;
        }
        Ok(self)
    }

    /// What the daemon published, as its answer to [`get_all`] says.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a refusal, a body of another signature than
    /// `a{sv}`, or a value [`Sound::with`] refuses.
    pub fn read(answer: &Message) -> Result<Self, Malformed> {
        // The signature holds one dictionary.
        answer
            .returned("a{sv}")?
            .iter()
            .filter_map(Value::array)
            .try_fold(Self::default(), Self::with)
    }
}

/// `devices` as the bus carries them: `a(ss)`.
fn listed(devices: &[(String, String)]) -> Array {
    Array::of_string_pairs(devices.iter().cloned())
}

/// What a person asks of the sound: a write of one of its properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The default device of the direction set to a level, in percent.
    Volume(Direction, u8),
    /// The default device of the direction muted, or not.
    Muted(Direction, bool),
    /// The device named chosen as the direction's default.
    Device(Direction, String),
}

/// Why a write of a property that may be written asks no change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unasked {
    /// A level outside 0 to 100.
    #[error("a volume is from 0 to 100")]
    Volume,
    /// A property no change writes, or a value of another type than its
    /// own.
    #[error("the property is not one a change writes, or its value is of another type")]
    Property,
}

impl Change {
    /// The property it writes.
    #[must_use]
    pub const fn property(&self) -> &'static Property {
        match self {
            Self::Volume(direction, _) => direction.volume(),
            Self::Muted(direction, _) => direction.muted(),
            Self::Device(direction, _) => direction.device(),
        }
    }

    /// The value it writes.
    #[must_use]
    pub fn value(&self) -> Value {
        match self {
            Self::Volume(_, percent) => Value::Int32(i32::from(*percent)),
            Self::Muted(_, muted) => (*muted).into(),
            Self::Device(_, name) => name.as_str().into(),
        }
    }

    /// The change a write of `property` to `value` asks.
    ///
    /// # Errors
    ///
    /// [`Unasked`] for a level outside 0 to 100, and for a property no
    /// change writes or a value of another type than its own -- which the
    /// served object's description refuses before a change is asked.
    pub fn of(property: &Property, value: &Value) -> Result<Self, Unasked> {
        for direction in Direction::ALL {
            match value {
                Value::Int32(level) if property == direction.volume() => {
                    return u8::try_from(*level)
                        .ok()
                        .filter(|level| *level <= 100)
                        .map(|level| Self::Volume(direction, level))
                        .ok_or(Unasked::Volume);
                }
                Value::Boolean(muted) if property == direction.muted() => {
                    return Ok(Self::Muted(direction, *muted));
                }
                Value::String(name) if property == direction.device() => {
                    return Ok(Self::Device(direction, name.clone()));
                }
                _ => {}
            }
        }
        Err(Unasked::Property)
    }

    /// The call that asks it of the daemon.
    ///
    /// # Errors
    ///
    /// None in practice: every name in it is fixed.
    pub fn call(&self) -> Result<Message, message::Error> {
        set_of(PATH, &DESCRIBED, self.property(), self.value())
    }
}

/// The call that asks for every value of the object.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn get_all() -> Result<Message, message::Error> {
    get_all_of(PATH, &DESCRIBED)
}

#[cfg(test)]
mod tests {
    //! The object's values written and read back, and its writes as the
    //! daemon reads them.

    use std::num::NonZeroU32;

    use atomos_dbus::description::Object;
    use atomos_dbus::message::Message;
    use atomos_dbus::value::Value;
    use proptest::prelude::*;

    use super::{Change, DESCRIBED, Direction, OUTPUTS, RECORDING, Side, Sound, Unasked, get_all};

    fn side() -> impl Strategy<Value = Side> {
        (
            proptest::option::of(0_u8..=100),
            any::<bool>(),
            "[a-z._]{0,12}",
            proptest::collection::vec(("[a-z._]{1,12}", "\\PC{0,12}"), 0..4),
        )
            .prop_map(|(volume, muted, device, devices)| Side {
                volume,
                muted,
                device,
                devices,
            })
    }

    fn sound() -> impl Strategy<Value = Sound> {
        (side(), side(), any::<bool>(), any::<bool>()).prop_map(
            |(output, input, headphones, recording)| Sound {
                output,
                input,
                headphones,
                recording,
            },
        )
    }

    #[test]
    fn the_description_is_the_daemon_s_object() {
        // Technique: example. Oracle: the D-Bus Specification's grammars,
        // held by atomos-dbus's description.
        let object = Object::new(&[&DESCRIBED])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for written in [
            "<interface name=\"de.ts13.atomos.SettingsDaemon.Sound\">",
            "<property name=\"Outputs\" type=\"a(ss)\" access=\"read\"/>",
            "<property name=\"InputMuted\" type=\"b\" access=\"readwrite\"/>",
        ] {
            assert!(object.document().contains(written), "{}", object.document());
        }
    }

    #[test]
    fn a_write_the_daemon_does_not_take_asks_no_change() {
        // Technique: breaker. Oracle: the interface's ranges and access.
        assert_eq!(
            Change::of(Direction::Output.volume(), &Value::Int32(101)),
            Err(Unasked::Volume)
        );
        assert_eq!(
            Change::of(Direction::Input.volume(), &Value::Int32(-1)),
            Err(Unasked::Volume)
        );
        assert_eq!(
            Change::of(&OUTPUTS, &Value::Boolean(true)),
            Err(Unasked::Property)
        );
        assert_eq!(
            Change::of(&RECORDING, &Value::Boolean(true)),
            Err(Unasked::Property)
        );
        assert_eq!(
            Change::of(Direction::Output.muted(), &Value::Int32(1)),
            Err(Unasked::Property)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: decision 0215, M22.12. Technique: property. Oracle:
        /// invariant.
        ///
        /// Anything the daemon publishes is read as it was published,
        /// whole and changed, and any change a reader asks is read by the
        /// daemon as it was asked.
        #[test]
        fn anything_published_and_asked_is_read_as_it_was_made(
            before in sound(),
            now in sound(),
            level in 0_u8..=100,
            muted in any::<bool>(),
            name in "[a-z._]{0,12}",
        ) {
            let asked = get_all().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let answer = asked
                .encode(NonZeroU32::MIN)
                .and_then(|bytes| Message::read(&bytes))
                .and_then(|sent| Message::method_return(&sent))
                .and_then(|answer| answer.with_body(vec![now.all().into()]))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(Sound::read(&answer), Ok(now.clone()));
            let changed = atomos_dbus::value::Array::variant_dictionary(
                now.changed_from(&before)
                    .into_iter()
                    .map(|(property, value)| (property.name().to_owned(), value)),
            );
            prop_assert_eq!(before.with(&changed), Ok(now.clone()));
            for direction in Direction::ALL {
                for change in [
                    Change::Volume(direction, level),
                    Change::Muted(direction, muted),
                    Change::Device(direction, name.clone()),
                ] {
                    let call = change.call().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    let body = call.body().unwrap_or_default();
                    let property = body.get(1).and_then(Value::string);
                    prop_assert_eq!(property, Some(change.property().name()));
                    let value = body.get(2).and_then(Value::variant);
                    prop_assert_eq!(
                        value.map(|value| Change::of(change.property(), value)),
                        Some(Ok(change.clone()))
                    );
                }
            }
        }
    }
}
