// SPDX-License-Identifier: Apache-2.0

//! The parameters a session policy reads and sets, as SPA lays them out:
//! a device's profiles and routes (`spa/param/profile.h`,
//! `spa/param/route.h`), a node's or a route's volumes (`spa/param/props.h`),
//! a node's port configuration (`spa/param/port-config.h`) and the commands
//! a node is sent (`spa/node/command.h`) -- each an object of its type,
//! its properties keyed by SPA's numbers.
//!
//! A value is written with the properties SPA's own builder writes for the
//! same request, and read by its keys: a property this reader does not
//! know is passed over, as SPA's parser passes it over, so that a newer
//! daemon's longer object still reads; a property it knows of another
//! type, or a key the parameter cannot be without, is refused.

use crate::pod::{Elements, Object, Property, Text, Value};
use crate::protocol::Direction;

/// `SPA_TYPE_OBJECT_Props`.
const OBJECT_PROPS: u32 = 0x4_0002;
/// `SPA_TYPE_OBJECT_Format`.
const OBJECT_FORMAT: u32 = 0x4_0003;
/// `SPA_TYPE_OBJECT_ParamProfile`.
const OBJECT_PROFILE: u32 = 0x4_0007;
/// `SPA_TYPE_OBJECT_ParamPortConfig`.
const OBJECT_PORT_CONFIG: u32 = 0x4_0008;
/// `SPA_TYPE_OBJECT_ParamRoute`.
const OBJECT_ROUTE: u32 = 0x4_0009;
/// `SPA_TYPE_COMMAND_Node`.
const COMMAND_NODE: u32 = 0x3_0002;

/// `SPA_PROP_volume`.
const PROP_VOLUME: u32 = 0x1_0003;
/// `SPA_PROP_mute`.
const PROP_MUTE: u32 = 0x1_0004;
/// `SPA_PROP_channelVolumes`.
const PROP_CHANNEL_VOLUMES: u32 = 0x1_0008;
/// `SPA_PROP_channelMap`.
const PROP_CHANNEL_MAP: u32 = 0x1_000b;

/// Why a value is not the parameter it was read as.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A value that is no object of the parameter's type.
    #[error("the value is no object of SPA's type {expected:#x}")]
    Kind {
        /// The type the parameter's object is.
        expected: u32,
    },
    /// A key the parameter cannot be without, missing.
    #[error("the key {0} of the parameter is missing")]
    Missing(u32),
    /// A key of another type than SPA gives it.
    #[error("the key {0} of the parameter is not of its type")]
    Type(u32),
}

/// A parameter's identifier (`enum spa_param_type`), of those a policy
/// reads and sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamId {
    /// `SPA_PARAM_Props`: a node's volumes.
    Props,
    /// `SPA_PARAM_EnumProfile`: a device's profiles.
    EnumProfile,
    /// `SPA_PARAM_Profile`: the profile a device has.
    Profile,
    /// `SPA_PARAM_EnumPortConfig`: the port configurations a node offers.
    EnumPortConfig,
    /// `SPA_PARAM_PortConfig`: the one it has.
    PortConfig,
    /// `SPA_PARAM_EnumRoute`: a device's routes, its ports.
    EnumRoute,
    /// `SPA_PARAM_Route`: the routes a device has active.
    Route,
}

impl ParamId {
    /// Its number on the wire.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Props => 2,
            Self::EnumProfile => 8,
            Self::Profile => 9,
            Self::EnumPortConfig => 10,
            Self::PortConfig => 11,
            Self::EnumRoute => 12,
            Self::Route => 13,
        }
    }
}

/// Whether a profile or a route can be used (`enum
/// spa_param_availability`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// `SPA_PARAM_AVAILABILITY_unknown`.
    Unknown,
    /// `SPA_PARAM_AVAILABILITY_no`: nothing is plugged into the port.
    No,
    /// `SPA_PARAM_AVAILABILITY_yes`.
    Yes,
}

impl Availability {
    /// The availability `number` is; a number SPA does not define is
    /// read as unknown, as SPA's own consumers read it.
    const fn of(number: u32) -> Self {
        match number {
            1 => Self::No,
            2 => Self::Yes,
            _ => Self::Unknown,
        }
    }
}

/// A node's volumes, where they are said (`SPA_TYPE_OBJECT_Props`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Props {
    /// The volume, 1.0 unattenuated.
    pub volume: Option<f32>,
    /// Whether it is muted.
    pub mute: Option<bool>,
    /// Each channel's volume, linear.
    pub channel_volumes: Option<Vec<f32>>,
    /// Each channel's position (`enum spa_audio_channel`), in the order of
    /// its volumes.
    pub channel_map: Option<Vec<u32>>,
}

impl Props {
    /// The volumes as the parameter `Props` is set to them, the parts
    /// that are none left out.
    #[must_use]
    pub fn value(&self) -> Value {
        let mut properties = Vec::new();
        if let Some(volume) = self.volume {
            properties.push(property(PROP_VOLUME, Value::Float(volume)));
        }
        if let Some(mute) = self.mute {
            properties.push(property(PROP_MUTE, Value::Bool(mute)));
        }
        if let Some(volumes) = &self.channel_volumes {
            properties.push(property(
                PROP_CHANNEL_VOLUMES,
                Value::Array(Elements::Float(volumes.clone())),
            ));
        }
        if let Some(map) = &self.channel_map {
            properties.push(property(
                PROP_CHANNEL_MAP,
                Value::Array(Elements::Id(map.clone())),
            ));
        }
        object(OBJECT_PROPS, ParamId::Props, properties)
    }

    /// The volumes `value` says.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is no `Props` object or a volume is not of its
    /// type.
    pub fn of(value: &Value) -> Result<Self, Error> {
        let keys = Keys::of(value, OBJECT_PROPS)?;
        Ok(Self {
            volume: keys.optional(PROP_VOLUME, |value| match value {
                Value::Float(volume) => Some(*volume),
                _ => None,
            })?,
            mute: keys.optional(PROP_MUTE, |value| match value {
                Value::Bool(mute) => Some(*mute),
                _ => None,
            })?,
            channel_volumes: keys.optional(PROP_CHANNEL_VOLUMES, |value| match value {
                Value::Array(Elements::Float(volumes)) => Some(volumes.clone()),
                Value::Array(Elements::None) => Some(Vec::new()),
                _ => None,
            })?,
            channel_map: keys.optional(PROP_CHANNEL_MAP, |value| match value {
                Value::Array(Elements::Id(map)) => Some(map.clone()),
                Value::Array(Elements::None) => Some(Vec::new()),
                _ => None,
            })?,
        })
    }
}

/// A device's profile (`SPA_TYPE_OBJECT_ParamProfile`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Its index, what it is chosen by.
    pub index: i32,
    /// Its name (`output:analog-stereo+input:analog-stereo`).
    pub name: Option<Text>,
    /// What it is called to a person.
    pub description: Option<Text>,
    /// How much it is preferred.
    pub priority: Option<i32>,
    /// Whether it can be used.
    pub available: Availability,
    /// The classes of the nodes it makes, each with how many
    /// (`Audio/Sink`, 1): what a person reads as its outputs and inputs.
    pub classes: Vec<(Text, i32)>,
}

impl Profile {
    /// The profile `value` says.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is no profile, has no index, or a key is not
    /// of its type.
    pub fn of(value: &Value) -> Result<Self, Error> {
        let keys = Keys::of(value, OBJECT_PROFILE)?;
        Ok(Self {
            index: keys.required(1, int)?,
            name: keys.optional(2, text)?,
            description: keys.optional(3, text)?,
            priority: keys.optional(4, int)?,
            available: keys
                .optional(5, id)?
                .map_or(Availability::Unknown, Availability::of),
            classes: keys.optional(7, classes)?.unwrap_or_default(),
        })
    }

    /// The parameter `Profile` that chooses the profile of `index`, kept
    /// by the device as the person's choice where `save`.
    #[must_use]
    pub fn chosen(index: i32, save: bool) -> Value {
        object(
            OBJECT_PROFILE,
            ParamId::Profile,
            vec![
                property(1, Value::Int(index)),
                property(8, Value::Bool(save)),
            ],
        )
    }

    /// Whether the profile `value` says is kept as the person's choice:
    /// its `save` (key 8, `SPA_PARAM_PROFILE_save`), which ACP writes on
    /// the current profile -- true where a client chose it with `save`,
    /// false where the device chose it itself (`alsa-acp-device.c`). No `save`, one that is no `Bool`, or no profile at all, is
    /// not kept; nothing is refused.
    #[must_use]
    pub fn saved(value: &Value) -> bool {
        flagged(value, OBJECT_PROFILE, 8)
    }
}

/// A device's route: a port of it, a headphone jack or a speaker
/// (`SPA_TYPE_OBJECT_ParamRoute`).
#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    /// Its index, what it is chosen by.
    pub index: i32,
    /// Whether it plays or records.
    pub direction: Direction,
    /// The device of the profile it is active on, where it is active.
    pub device: Option<i32>,
    /// Its name (`analog-output-headphones`).
    pub name: Option<Text>,
    /// What it is called to a person.
    pub description: Option<Text>,
    /// How much it is preferred.
    pub priority: Option<i32>,
    /// Whether something is plugged into it.
    pub available: Availability,
    /// The profiles it belongs to.
    pub profiles: Vec<i32>,
    /// The devices of the profile it may be active on.
    pub devices: Vec<i32>,
    /// Its volumes, where it is active.
    pub props: Option<Props>,
}

impl Route {
    /// The route `value` says.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is no route, has no index or direction, or a key
    /// is not of its type.
    pub fn of(value: &Value) -> Result<Self, Error> {
        let keys = Keys::of(value, OBJECT_ROUTE)?;
        let direction = match keys.required(2, id)? {
            0 => Direction::Input,
            1 => Direction::Output,
            _ => return Err(Error::Type(2)),
        };
        Ok(Self {
            index: keys.required(1, int)?,
            direction,
            device: keys.optional(3, int)?,
            name: keys.optional(4, text)?,
            description: keys.optional(5, text)?,
            priority: keys.optional(6, int)?,
            available: keys
                .optional(7, id)?
                .map_or(Availability::Unknown, Availability::of),
            profiles: keys.optional(9, ints)?.unwrap_or_default(),
            devices: keys.optional(11, ints)?.unwrap_or_default(),
            props: match keys.get(10) {
                Some(props) => Some(Props::of(props).map_err(|_| Error::Type(10))?),
                None => None,
            },
        })
    }

    /// Whether the route `value` says is kept as the person's choice: its
    /// `save` (key 13, `SPA_PARAM_ROUTE_save`), which ACP writes on an
    /// active route -- true where a client chose it with `save`, false
    /// where the device chose it itself (`alsa-acp-device.c`). No `save`, one that is no `Bool`, or no route at all, is
    /// not kept; nothing is refused.
    #[must_use]
    pub fn saved(value: &Value) -> bool {
        flagged(value, OBJECT_ROUTE, 13)
    }

    /// The parameter `Route` that makes the route of `index` active on the
    /// profile's device `device` with the volumes `props`, kept by the
    /// device as the person's choice where `save`.
    #[must_use]
    pub fn chosen(index: i32, device: i32, props: &Props, save: bool) -> Value {
        object(
            OBJECT_ROUTE,
            ParamId::Route,
            vec![
                property(1, Value::Int(index)),
                property(3, Value::Int(device)),
                property(10, props.value()),
                property(13, Value::Bool(save)),
            ],
        )
    }

    /// The parameter `Route` that makes the route of `index` active on the
    /// profile's device `device`, its volumes left as the device keeps
    /// them for it, kept as the person's choice where `save` -- a port
    /// chosen, as PipeWire's `PulseAudio` server writes it
    /// (`set_card_port`).
    #[must_use]
    pub fn switched(index: i32, device: i32, save: bool) -> Value {
        object(
            OBJECT_ROUTE,
            ParamId::Route,
            vec![
                property(1, Value::Int(index)),
                property(3, Value::Int(device)),
                property(13, Value::Bool(save)),
            ],
        )
    }
}

/// How a node's ports are laid out (`enum spa_param_port_config_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortConfigMode {
    /// `SPA_PARAM_PORT_CONFIG_MODE_none`: no ports.
    None,
    /// `SPA_PARAM_PORT_CONFIG_MODE_passthrough`: the device's own format.
    Passthrough,
    /// `SPA_PARAM_PORT_CONFIG_MODE_convert`: one port in the device's
    /// format, converted.
    Convert,
    /// `SPA_PARAM_PORT_CONFIG_MODE_dsp`: one port of 32-bit floats per
    /// channel, what clients are linked to.
    Dsp,
}

/// The format of a node's ports, one per channel, of planar 32-bit floats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DspFormat {
    /// The rate, in frames a second: the graph's.
    pub rate: i32,
    /// Each channel's position, a port each.
    pub positions: Vec<Channel>,
}

/// A channel's position (`enum spa_audio_channel`): those a policy names,
/// and any other by its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// `SPA_AUDIO_CHANNEL_MONO`.
    Mono,
    /// `SPA_AUDIO_CHANNEL_FL`.
    FrontLeft,
    /// `SPA_AUDIO_CHANNEL_FR`.
    FrontRight,
    /// Any other position, by its number: [`Channel::of_name`] reads none
    /// of the three above as one, and a policy names those by them.
    Other(u32),
}

/// `SPA_AUDIO_CHANNEL_AUX0`, the first auxiliary channel's number.
const AUXILIARY_FIRST: u32 = 0x1000;

/// `SPA_AUDIO_CHANNEL_LAST_Aux`, the last auxiliary channel's number.
const AUXILIARY_LAST: u32 = 0x1fff;

/// Each position's short name and its number (`enum spa_audio_channel`,
/// SPA 1.4.2's `spa/param/audio/raw.h`), as ACP writes it in a node's
/// `audio.position` (`alsa/acp/acp.c`, `channel_names`) -- and `LLFR`, the
/// name SPA 1.4.2's own type table gives left LFE (`raw-types.h`), which
/// later versions spell as ACP does.
const SHORT_NAMES: [(&str, u32); 39] = [
    ("UNK", 0),
    ("NA", 1),
    ("MONO", 2),
    ("FL", 3),
    ("FR", 4),
    ("FC", 5),
    ("LFE", 6),
    ("SL", 7),
    ("SR", 8),
    ("FLC", 9),
    ("FRC", 10),
    ("RC", 11),
    ("RL", 12),
    ("RR", 13),
    ("TC", 14),
    ("TFL", 15),
    ("TFC", 16),
    ("TFR", 17),
    ("TRL", 18),
    ("TRC", 19),
    ("TRR", 20),
    ("RLC", 21),
    ("RRC", 22),
    ("FLW", 23),
    ("FRW", 24),
    ("LFE2", 25),
    ("FLH", 26),
    ("FCH", 27),
    ("FRH", 28),
    ("TFLC", 29),
    ("TFRC", 30),
    ("TSL", 31),
    ("TSR", 32),
    ("LLFE", 33),
    ("LLFR", 33),
    ("RLFE", 34),
    ("BC", 35),
    ("BLC", 36),
    ("BRC", 37),
];

impl Channel {
    /// Its number on the wire.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Mono => 2,
            Self::FrontLeft => 3,
            Self::FrontRight => 4,
            Self::Other(number) => number,
        }
    }

    /// The position of the short name `name` (`FL`, `LFE`, `AUX7`), as ACP
    /// writes it in a node's `audio.position`: one of SPA's names for its
    /// positions from `UNK` (0) to `BRC` (37), or `AUX` and the auxiliary
    /// channel's index in decimal, as ACP writes
    /// every one up to `SPA_AUDIO_CHANNEL_LAST_Aux` (`acp_channel_str`).
    /// Any other name, a case or a leading zero ACP does not write among
    /// them, is none.
    #[must_use]
    pub fn of_name(name: &str) -> Option<Self> {
        let number = match name.strip_prefix("AUX") {
            Some(index)
                if !index.is_empty()
                    && index.bytes().all(|digit| digit.is_ascii_digit())
                    && (index == "0" || !index.starts_with('0')) =>
            {
                index
                    .parse::<u32>()
                    .ok()
                    .and_then(|index| AUXILIARY_FIRST.checked_add(index))
                    .filter(|number| *number <= AUXILIARY_LAST)?
            }
            _ => SHORT_NAMES.iter().find(|(short, _)| *short == name)?.1,
        };
        Some(match number {
            2 => Self::Mono,
            3 => Self::FrontLeft,
            4 => Self::FrontRight,
            other => Self::Other(other),
        })
    }
}

/// The parameter `PortConfig` that lays a node's ports of `direction` out
/// in `mode`, with monitor ports beside them where `monitor`: what makes
/// the ports of a node a device made through an adapter, which has none
/// until it is told (`spa/param/port-config.h`). Where `format` is given,
/// the configuration carries the format the ports are made of -- SPA's
/// planar 32-bit floats (`SPA_AUDIO_FORMAT_F32P`), one port per channel,
/// as WirePlumber's adapter writes it --; the converter makes no port of
/// a format it is not told.
#[must_use]
pub fn port_config(
    direction: Direction,
    mode: PortConfigMode,
    monitor: bool,
    format: Option<&DspFormat>,
) -> Value {
    let mode = match mode {
        PortConfigMode::None => 0,
        PortConfigMode::Passthrough => 1,
        PortConfigMode::Convert => 2,
        PortConfigMode::Dsp => 3,
    };
    let direction = match direction {
        Direction::Input => 0,
        Direction::Output => 1,
    };
    let mut properties = vec![
        property(1, Value::Id(direction)),
        property(2, Value::Id(mode)),
        property(3, Value::Bool(monitor)),
    ];
    if let Some(DspFormat { rate, positions }) = format {
        let format = Value::Object(Object {
            kind: OBJECT_FORMAT,
            // `SPA_PARAM_Format`.
            id: 4,
            properties: vec![
                // The media's type and subtype: audio, raw.
                property(1, Value::Id(1)),
                property(2, Value::Id(1)),
                property(0x1_0001, Value::Id(0x206)),
                property(0x1_0003, Value::Int(*rate)),
                property(
                    0x1_0004,
                    Value::Int(i32::try_from(positions.len()).unwrap_or(i32::MAX)),
                ),
                property(
                    0x1_0005,
                    Value::Array(Elements::Id(
                        positions.iter().map(|channel| channel.number()).collect(),
                    )),
                ),
            ],
        });
        properties.push(property(5, format));
    }
    object(OBJECT_PORT_CONFIG, ParamId::PortConfig, properties)
}

/// A command a node is sent (`enum spa_node_command`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeCommand {
    /// `SPA_NODE_COMMAND_Suspend`: its device closed, its format dropped --
    /// what an idle node is put to, to save power.
    Suspend,
    /// `SPA_NODE_COMMAND_Pause`.
    Pause,
    /// `SPA_NODE_COMMAND_Start`.
    Start,
}

impl NodeCommand {
    /// The command as the object `Node::SendCommand` carries.
    #[must_use]
    pub fn value(self) -> Value {
        let id = match self {
            Self::Suspend => 0,
            Self::Pause => 1,
            Self::Start => 2,
        };
        Value::Object(Object {
            kind: COMMAND_NODE,
            id,
            properties: Vec::new(),
        })
    }
}

/// The object of the type `kind` for the parameter `id`, of `properties`.
fn object(kind: u32, id: ParamId, properties: Vec<Property>) -> Value {
    Value::Object(Object {
        kind,
        id: id.number(),
        properties,
    })
}

/// The property `key` of `value`, of no flags.
const fn property(key: u32, value: Value) -> Property {
    Property {
        key,
        flags: 0,
        value,
    }
}

/// An `Int`'s value.
const fn int(value: &Value) -> Option<i32> {
    match value {
        Value::Int(value) => Some(*value),
        _ => None,
    }
}

/// An `Id`'s value.
const fn id(value: &Value) -> Option<u32> {
    match value {
        Value::Id(value) => Some(*value),
        _ => None,
    }
}

/// A `String`'s value.
fn text(value: &Value) -> Option<Text> {
    match value {
        Value::String(text) => Some(text.clone()),
        _ => None,
    }
}

/// A profile's classes (`SPA_PARAM_PROFILE_classes`): a struct of their
/// count, then of a struct for each -- its class and how many nodes of it,
/// and what follows of it, which is passed over -- as ACP writes it
/// (`alsa-acp-device.c`). An entry not of that form is passed over, as
/// PipeWire's `PulseAudio` server passes it over (`collect.c`).
fn classes(value: &Value) -> Option<Vec<(Text, i32)>> {
    let Value::Struct(entries) = value else {
        return None;
    };
    Some(
        entries
            .iter()
            .filter_map(|entry| match entry {
                Value::Struct(fields) => match fields.as_slice() {
                    [Value::String(class), Value::Int(count), ..] => Some((class.clone(), *count)),
                    _ => None,
                },
                _ => None,
            })
            .collect(),
    )
}

/// An array of `Int`s, or one SPA wrote of none.
fn ints(value: &Value) -> Option<Vec<i32>> {
    match value {
        Value::Array(Elements::Int(values)) => Some(values.clone()),
        Value::Array(Elements::None) => Some(Vec::new()),
        _ => None,
    }
}

/// Whether `value` is an object of `kind` whose `key` is the `Bool` true.
fn flagged(value: &Value, kind: u32, key: u32) -> bool {
    Keys::of(value, kind)
        .ok()
        .and_then(|keys| keys.get(key))
        .is_some_and(|save| matches!(save, Value::Bool(true)))
}

/// An object's properties, read by their keys.
struct Keys<'a> {
    /// Its properties.
    properties: &'a [Property],
}

impl<'a> Keys<'a> {
    /// The properties of `value`, which must be an object of `kind`.
    fn of(value: &'a Value, kind: u32) -> Result<Self, Error> {
        match value {
            Value::Object(object) if object.kind == kind => Ok(Self {
                properties: &object.properties,
            }),
            _ => Err(Error::Kind { expected: kind }),
        }
    }

    /// The value of `key`, where the object has it.
    fn get(&self, key: u32) -> Option<&'a Value> {
        self.properties
            .iter()
            .find(|property| property.key == key)
            .map(|property| &property.value)
    }

    /// The value of `key` as `read` reads it, where the object has it.
    fn optional<T>(
        &self,
        key: u32,
        read: impl Fn(&Value) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        self.get(key)
            .map(|value| read(value).ok_or(Error::Type(key)))
            .transpose()
    }

    /// The value of `key` as `read` reads it, which the object must have.
    fn required<T>(&self, key: u32, read: impl Fn(&Value) -> Option<T>) -> Result<T, Error> {
        self.optional(key, read)?.ok_or(Error::Missing(key))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Availability, Channel, DspFormat, Error, NodeCommand, ParamId, PortConfigMode, Profile,
        Props, Route, port_config,
    };
    use crate::pod::{Elements, Object, Property, Text, Value};
    use crate::protocol::Direction;

    fn text(text: &str) -> Text {
        Text::new(text).expect("no zero")
    }

    fn property(key: u32, value: Value) -> Property {
        Property {
            key,
            flags: 0,
            value,
        }
    }

    fn object(kind: u32, id: u32, properties: Vec<Property>) -> Value {
        Value::Object(Object {
            kind,
            id,
            properties,
        })
    }

    /// A profile as ACP enumerates one (`alsa-acp-device.c`,
    /// `enum_profile`): its index, name, description, priority,
    /// availability, an info struct and its classes, the last two keys
    /// this reader passes over.
    fn enumerated_profile(available: u32) -> Value {
        object(
            0x4_0007,
            8,
            vec![
                property(1, Value::Int(1)),
                property(2, Value::String(text("output:analog-stereo"))),
                property(3, Value::String(text("Analog Stereo Output"))),
                property(4, Value::Int(6500)),
                property(5, Value::Id(available)),
                property(6, Value::Struct(vec![Value::Int(0)])),
                property(
                    7,
                    Value::Struct(vec![
                        Value::Int(1),
                        Value::Struct(vec![
                            Value::String(text("Audio/Sink")),
                            Value::Int(1),
                            Value::String(text("card.profile.devices")),
                            Value::Array(Elements::Int(vec![0])),
                        ]),
                        Value::Struct(vec![Value::Int(7)]),
                    ]),
                ),
            ],
        )
    }

    /// A route as ACP enumerates an active one (`enum_route`, `Route`).
    fn active_route() -> Value {
        object(
            0x4_0009,
            13,
            vec![
                property(1, Value::Int(2)),
                property(2, Value::Id(1)),
                property(3, Value::Int(4)),
                property(4, Value::String(text("analog-output-headphones"))),
                property(5, Value::String(text("Headphones"))),
                property(6, Value::Int(9900)),
                property(7, Value::Id(2)),
                property(9, Value::Array(Elements::Int(vec![1, 3]))),
                property(11, Value::Array(Elements::Int(vec![4]))),
                property(
                    10,
                    object(
                        0x4_0002,
                        13,
                        vec![
                            property(0x1_0004, Value::Bool(false)),
                            property(0x1_0008, Value::Array(Elements::Float(vec![0.5, 0.5]))),
                            property(0x1_0009, Value::Float(1.0)),
                        ],
                    ),
                ),
                property(13, Value::Bool(true)),
            ],
        )
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: partition. Oracle: specification.
    #[test]
    fn every_parameter_is_spa_s_number_for_it() {
        let numbers = [
            ParamId::Props,
            ParamId::EnumProfile,
            ParamId::Profile,
            ParamId::EnumPortConfig,
            ParamId::PortConfig,
            ParamId::EnumRoute,
            ParamId::Route,
        ]
        .map(ParamId::number);
        assert_eq!(numbers, [2, 8, 9, 10, 11, 12, 13]);
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_profile_acp_enumerates_is_read_by_its_keys() {
        assert_eq!(
            Profile::of(&enumerated_profile(2)),
            Ok(Profile {
                index: 1,
                name: Some(text("output:analog-stereo")),
                description: Some(text("Analog Stereo Output")),
                priority: Some(6500),
                available: Availability::Yes,
                classes: vec![(text("Audio/Sink"), 1)],
            })
        );
        let availability = |number| Profile::of(&enumerated_profile(number)).map(|p| p.available);
        assert_eq!(availability(0), Ok(Availability::Unknown));
        assert_eq!(availability(1), Ok(Availability::No));
        assert_eq!(availability(9), Ok(Availability::Unknown));
        let bare = object(0x4_0007, 9, vec![property(1, Value::Int(0))]);
        assert_eq!(
            Profile::of(&bare),
            Ok(Profile {
                index: 0,
                name: None,
                description: None,
                priority: None,
                available: Availability::Unknown,
                classes: Vec::new(),
            })
        );
        let unclassed = object(
            0x4_0007,
            9,
            vec![property(1, Value::Int(0)), property(7, Value::Int(1))],
        );
        assert_eq!(Profile::of(&unclassed), Err(Error::Type(7)));
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_profile_without_its_index_of_another_type_or_no_profile_is_refused() {
        assert_eq!(
            Profile::of(&object(0x4_0007, 9, Vec::new())),
            Err(Error::Missing(1))
        );
        assert_eq!(
            Profile::of(&object(0x4_0007, 9, vec![property(1, Value::Long(1))])),
            Err(Error::Type(1))
        );
        assert_eq!(
            Profile::of(&object(
                0x4_0007,
                9,
                vec![property(1, Value::Int(1)), property(2, Value::Int(2))]
            )),
            Err(Error::Type(2))
        );
        // Its availability an enumeration's `Id`, never a number.
        assert_eq!(
            Profile::of(&object(
                0x4_0007,
                9,
                vec![property(1, Value::Int(1)), property(5, Value::Int(2))]
            )),
            Err(Error::Type(5))
        );
        assert_eq!(
            Profile::of(&active_route()),
            Err(Error::Kind { expected: 0x4_0007 })
        );
        assert_eq!(
            Profile::of(&Value::Int(1)),
            Err(Error::Kind { expected: 0x4_0007 })
        );
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_profile_chosen_is_written_as_spa_s_builder_writes_it() {
        assert_eq!(
            Profile::chosen(3, true),
            object(
                0x4_0007,
                9,
                vec![property(1, Value::Int(3)), property(8, Value::Bool(true))]
            )
        );
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_short_name_acp_writes_is_spa_s_number_for_its_position() {
        // `enum spa_audio_channel` of SPA 1.4.2's `raw.h`, transcribed.
        let named = [
            ("UNK", 0),
            ("NA", 1),
            ("FC", 5),
            ("LFE", 6),
            ("SL", 7),
            ("SR", 8),
            ("FLC", 9),
            ("FRC", 10),
            ("RC", 11),
            ("RL", 12),
            ("RR", 13),
            ("TC", 14),
            ("TFL", 15),
            ("TFC", 16),
            ("TFR", 17),
            ("TRL", 18),
            ("TRC", 19),
            ("TRR", 20),
            ("RLC", 21),
            ("RRC", 22),
            ("FLW", 23),
            ("FRW", 24),
            ("LFE2", 25),
            ("FLH", 26),
            ("FCH", 27),
            ("FRH", 28),
            ("TFLC", 29),
            ("TFRC", 30),
            ("TSL", 31),
            ("TSR", 32),
            ("LLFE", 33),
            ("LLFR", 33),
            ("RLFE", 34),
            ("BC", 35),
            ("BLC", 36),
            ("BRC", 37),
            ("AUX0", 0x1000),
            ("AUX1", 0x1001),
            ("AUX10", 0x100a),
            ("AUX63", 0x103f),
            ("AUX4095", 0x1fff),
        ];
        for (name, number) in named {
            let channel = Channel::of_name(name);
            assert_eq!(channel, Some(Channel::Other(number)), "{name}");
            assert_eq!(channel.map(Channel::number), Some(number), "{name}");
        }
        assert_eq!(Channel::of_name("MONO"), Some(Channel::Mono));
        assert_eq!(Channel::of_name("FL"), Some(Channel::FrontLeft));
        assert_eq!(Channel::of_name("FR"), Some(Channel::FrontRight));
        for unwritten in [
            "",
            "fl",
            "FL ",
            "AUX",
            "AUX01",
            "AUX-1",
            "AUX+1",
            "AUX4096",
            "AUX99999999999",
            "CUSTOM",
        ] {
            assert_eq!(Channel::of_name(unwritten), None, "{unwritten:?}");
        }
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_profile_is_saved_where_its_save_key_is_true_and_never_refused() {
        assert!(Profile::saved(&Profile::chosen(3, true)));
        assert!(!Profile::saved(&Profile::chosen(3, false)));
        // ACP's enumeration carries no `save`.
        assert!(!Profile::saved(&enumerated_profile(2)));
        let counted = object(
            0x4_0007,
            9,
            vec![property(1, Value::Int(3)), property(8, Value::Int(1))],
        );
        assert!(!Profile::saved(&counted), "a save that is no Bool");
        assert!(!Profile::saved(&active_route()), "a route, saved");
        assert!(!Profile::saved(&Value::Bool(true)));
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_route_is_saved_where_its_save_key_is_true_and_never_refused() {
        assert!(Route::saved(&active_route()));
        assert!(!Route::saved(&Route::chosen(
            2,
            4,
            &Props::default(),
            false
        )));
        let counted = object(
            0x4_0009,
            10,
            vec![property(1, Value::Int(2)), property(13, Value::Int(1))],
        );
        assert!(!Route::saved(&counted), "a save that is no Bool");
        let unsaid = object(0x4_0009, 10, vec![property(1, Value::Int(2))]);
        assert!(!Route::saved(&unsaid), "no save");
        assert!(!Route::saved(&Profile::chosen(3, true)), "a profile, saved");
        assert!(!Route::saved(&Value::None));
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_route_acp_enumerates_is_read_by_its_keys_its_volumes_among_them() {
        assert_eq!(
            Route::of(&active_route()),
            Ok(Route {
                index: 2,
                direction: Direction::Output,
                device: Some(4),
                name: Some(text("analog-output-headphones")),
                description: Some(text("Headphones")),
                priority: Some(9900),
                available: Availability::Yes,
                profiles: vec![1, 3],
                devices: vec![4],
                props: Some(Props {
                    volume: None,
                    mute: Some(false),
                    channel_volumes: Some(vec![0.5, 0.5]),
                    channel_map: None,
                }),
            })
        );
        let bare = object(
            0x4_0009,
            12,
            vec![
                property(1, Value::Int(0)),
                property(2, Value::Id(0)),
                property(9, Value::Array(Elements::None)),
            ],
        );
        assert_eq!(
            Route::of(&bare),
            Ok(Route {
                index: 0,
                direction: Direction::Input,
                device: None,
                name: None,
                description: None,
                priority: None,
                available: Availability::Unknown,
                profiles: Vec::new(),
                devices: Vec::new(),
                props: None,
            })
        );
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_route_of_no_direction_of_another_or_with_volumes_that_are_none_is_refused() {
        let route = |properties| Route::of(&object(0x4_0009, 12, properties));
        assert_eq!(
            route(vec![property(1, Value::Int(0))]),
            Err(Error::Missing(2))
        );
        assert_eq!(
            route(vec![property(1, Value::Int(0)), property(2, Value::Id(2))]),
            Err(Error::Type(2))
        );
        assert_eq!(
            route(vec![
                property(1, Value::Int(0)),
                property(2, Value::Id(0)),
                property(10, Value::Int(0))
            ]),
            Err(Error::Type(10))
        );
        assert_eq!(
            route(vec![
                property(1, Value::Int(0)),
                property(2, Value::Id(0)),
                property(9, Value::Array(Elements::Long(vec![1])))
            ]),
            Err(Error::Type(9))
        );
    }

    /// Verifies: REQ-PIPEWIRE-18. Technique: partition. Oracle: specification.
    #[test]
    fn a_port_switched_is_written_as_pipewire_s_pulseaudio_server_writes_it() {
        assert_eq!(
            Route::switched(1, 0, true),
            object(
                0x4_0009,
                13,
                vec![
                    property(1, Value::Int(1)),
                    property(3, Value::Int(0)),
                    property(13, Value::Bool(true)),
                ]
            )
        );
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_route_chosen_is_written_as_spa_s_builder_writes_it() {
        let muted = Props {
            mute: Some(true),
            ..Props::default()
        };
        assert_eq!(
            Route::chosen(2, 4, &muted, false),
            object(
                0x4_0009,
                13,
                vec![
                    property(1, Value::Int(2)),
                    property(3, Value::Int(4)),
                    property(
                        10,
                        object(0x4_0002, 2, vec![property(0x1_0004, Value::Bool(true))])
                    ),
                    property(13, Value::Bool(false)),
                ]
            )
        );
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: partition. Oracle: specification.
    #[test]
    fn volumes_are_written_and_read_by_spa_s_keys_and_one_of_another_type_is_refused() {
        let every = Props {
            volume: Some(0.25),
            mute: Some(true),
            channel_volumes: Some(vec![0.5, 1.0]),
            channel_map: Some(vec![3, 4]),
        };
        assert_eq!(
            every.value(),
            object(
                0x4_0002,
                2,
                vec![
                    property(0x1_0003, Value::Float(0.25)),
                    property(0x1_0004, Value::Bool(true)),
                    property(0x1_0008, Value::Array(Elements::Float(vec![0.5, 1.0]))),
                    property(0x1_000b, Value::Array(Elements::Id(vec![3, 4]))),
                ]
            )
        );
        assert_eq!(Props::default().value(), object(0x4_0002, 2, Vec::new()));
        let none = object(
            0x4_0002,
            2,
            vec![
                property(0x1_0008, Value::Array(Elements::None)),
                property(0x1_000b, Value::Array(Elements::None)),
            ],
        );
        assert_eq!(
            Props::of(&none).map(|props| (props.channel_volumes, props.channel_map)),
            Ok((Some(Vec::new()), Some(Vec::new())))
        );
        for (key, wrong) in [
            (0x1_0003, Value::Double(0.5)),
            (0x1_0004, Value::Int(1)),
            (0x1_0008, Value::Array(Elements::Double(vec![0.5]))),
            (0x1_000b, Value::Array(Elements::Int(vec![3]))),
        ] {
            assert_eq!(
                Props::of(&object(0x4_0002, 2, vec![property(key, wrong)])),
                Err(Error::Type(key))
            );
        }
    }

    /// Verifies: REQ-PIPEWIRE-13. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_port_configuration_and_command_is_spa_s_number_for_it() {
        for (direction, number) in [(Direction::Input, 0), (Direction::Output, 1)] {
            for (mode, id) in [
                (PortConfigMode::None, 0),
                (PortConfigMode::Passthrough, 1),
                (PortConfigMode::Convert, 2),
                (PortConfigMode::Dsp, 3),
            ] {
                assert_eq!(
                    port_config(direction, mode, true, None),
                    object(
                        0x4_0008,
                        11,
                        vec![
                            property(1, Value::Id(number)),
                            property(2, Value::Id(id)),
                            property(3, Value::Bool(true)),
                        ]
                    )
                );
            }
        }
        assert_eq!(
            port_config(
                Direction::Input,
                PortConfigMode::Dsp,
                false,
                Some(&DspFormat {
                    rate: 48_000,
                    positions: vec![Channel::Mono, Channel::FrontLeft, Channel::FrontRight],
                })
            ),
            object(
                0x4_0008,
                11,
                vec![
                    property(1, Value::Id(0)),
                    property(2, Value::Id(3)),
                    property(3, Value::Bool(false)),
                    property(
                        5,
                        object(
                            0x4_0003,
                            4,
                            vec![
                                property(1, Value::Id(1)),
                                property(2, Value::Id(1)),
                                property(0x1_0001, Value::Id(0x206)),
                                property(0x1_0003, Value::Int(48_000)),
                                property(0x1_0004, Value::Int(3)),
                                property(0x1_0005, Value::Array(Elements::Id(vec![2, 3, 4]))),
                            ]
                        )
                    ),
                ]
            )
        );
        for (command, id) in [
            (NodeCommand::Suspend, 0),
            (NodeCommand::Pause, 1),
            (NodeCommand::Start, 2),
        ] {
            assert_eq!(command.value(), object(0x3_0002, id, Vec::new()));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PIPEWIRE-13. Technique: property. Oracle: round-trip.
        #[test]
        fn volumes_written_read_back_as_themselves(
            volume in proptest::option::of(any::<f32>().prop_filter("a number", |v| !v.is_nan())),
            mute in proptest::option::of(any::<bool>()),
            channels in proptest::option::of(proptest::collection::vec(atomos_testkit::floats::within(0.0_f32..=4.0), 1..8)),
            map in proptest::option::of(proptest::collection::vec(any::<u32>(), 1..8)),
        ) {
            let props = Props { volume, mute, channel_volumes: channels, channel_map: map };
            let encoded = props.value().encode().expect("written");
            let read = crate::pod::read(&encoded).expect("read");
            prop_assert_eq!(Props::of(&read), Ok(props));
        }
    }
}
