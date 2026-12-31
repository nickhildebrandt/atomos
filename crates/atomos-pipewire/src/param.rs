// SPDX-License-Identifier: Apache-2.0

//! The parameters a session policy and a stream read and set, as SPA lays
//! them out: a device's profiles and routes (`spa/param/profile.h`,
//! `spa/param/route.h`), a node's or a route's volumes (`spa/param/props.h`),
//! a node's port configuration (`spa/param/port-config.h`), the commands a
//! node is sent (`spa/node/command.h`), and a port's raw video formats, its
//! buffers and their metadata (`spa/param/video/raw.h`,
//! `spa/param/buffers.h`) -- each an object of its type, its properties
//! keyed by SPA's numbers.
//!
//! A value is written with the properties SPA's own builder writes for the
//! same request, and read by its keys: a property this reader does not
//! know is passed over, as SPA's parser passes it over, so that a newer
//! daemon's longer object still reads; a property it knows of another
//! type, or a key the parameter cannot be without, is refused.

use crate::pod::{
    Choice, ChoiceKind, Elements, Fraction, Object, Property, Rectangle, Text, Value,
};
use crate::protocol::Direction;

/// `SPA_TYPE_OBJECT_Props`.
const OBJECT_PROPS: u32 = 0x4_0002;
/// `SPA_TYPE_OBJECT_Format`.
const OBJECT_FORMAT: u32 = 0x4_0003;
/// `SPA_TYPE_OBJECT_ParamBuffers`.
const OBJECT_BUFFERS: u32 = 0x4_0004;
/// `SPA_TYPE_OBJECT_ParamMeta`.
const OBJECT_META: u32 = 0x4_0005;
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

/// `SPA_FORMAT_mediaType`, `SPA_FORMAT_mediaSubtype`.
const FORMAT_MEDIA_TYPE: u32 = 1;
const FORMAT_MEDIA_SUBTYPE: u32 = 2;
/// `SPA_MEDIA_TYPE_audio`, `SPA_MEDIA_TYPE_video`, `SPA_MEDIA_SUBTYPE_raw`.
const MEDIA_AUDIO: u32 = 1;
const MEDIA_VIDEO: u32 = 2;
const MEDIA_RAW: u32 = 1;
/// `SPA_FORMAT_VIDEO_format`, `_size`, `_framerate`, `_maxFramerate`.
const FORMAT_VIDEO_FORMAT: u32 = 0x2_0001;
const FORMAT_VIDEO_SIZE: u32 = 0x2_0003;
const FORMAT_VIDEO_FRAMERATE: u32 = 0x2_0004;
const FORMAT_VIDEO_MAX_FRAMERATE: u32 = 0x2_0005;

/// `SPA_PARAM_BUFFERS_buffers`, `_blocks`, `_size`, `_stride`, `_align`,
/// `_dataType`.
const BUFFERS_BUFFERS: u32 = 1;
const BUFFERS_BLOCKS: u32 = 2;
const BUFFERS_SIZE: u32 = 3;
const BUFFERS_STRIDE: u32 = 4;
const BUFFERS_ALIGN: u32 = 5;
const BUFFERS_DATA_TYPE: u32 = 6;
/// `SPA_DATA_MemFd`: buffers in shared memory.
const DATA_MEMORY_FILE: u32 = 2;

/// `SPA_PARAM_META_type`, `SPA_PARAM_META_size`.
const META_TYPE: u32 = 1;
const META_SIZE: u32 = 2;

/// `SPA_META_Header`: a buffer's metadata of its time and sequence.
pub const META_HEADER: u32 = 1;
/// The bytes of [`META_HEADER`]'s metadata (`struct spa_meta_header`).
pub const HEADER_SIZE: u32 = 32;

/// The bytes of one pixel of each [`PixelFormat`].
pub const PIXEL: u32 = 4;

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
    /// A key of a value never offered: a format of another medium, or of
    /// a pixel layout not offered.
    #[error("the key {0} of the parameter holds a value never offered")]
    Unoffered(u32),
}

/// A parameter's identifier (`enum spa_param_type`), of those a policy
/// and a stream read and set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamId {
    /// `SPA_PARAM_Props`: a node's volumes.
    Props,
    /// `SPA_PARAM_EnumFormat`: the formats a port offers.
    EnumFormat,
    /// `SPA_PARAM_Format`: the one chosen of them.
    Format,
    /// `SPA_PARAM_Buffers`: the buffers a port asks for.
    Buffers,
    /// `SPA_PARAM_Meta`: the metadata its buffers carry.
    Meta,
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
            Self::EnumFormat => 3,
            Self::Format => 4,
            Self::Buffers => 5,
            Self::Meta => 6,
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
        let direction = Direction::of(i64::from(keys.required(2, id)?)).ok_or(Error::Type(2))?;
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

/// A channel's position (`enum spa_audio_channel`), of those a policy
/// names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// `SPA_AUDIO_CHANNEL_MONO`.
    Mono,
    /// `SPA_AUDIO_CHANNEL_FL`.
    FrontLeft,
    /// `SPA_AUDIO_CHANNEL_FR`.
    FrontRight,
}

impl Channel {
    /// Its number on the wire.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Mono => 2,
            Self::FrontLeft => 3,
            Self::FrontRight => 4,
        }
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
    let mut properties = vec![
        property(1, Value::Id(direction.number())),
        property(2, Value::Id(mode)),
        property(3, Value::Bool(monitor)),
    ];
    if let Some(DspFormat { rate, positions }) = format {
        let format = object(
            OBJECT_FORMAT,
            ParamId::Format,
            vec![
                property(FORMAT_MEDIA_TYPE, Value::Id(MEDIA_AUDIO)),
                property(FORMAT_MEDIA_SUBTYPE, Value::Id(MEDIA_RAW)),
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
        );
        properties.push(property(5, format));
    }
    object(OBJECT_PORT_CONFIG, ParamId::PortConfig, properties)
}

/// A command a node is sent (`enum spa_node_command`), of those a policy
/// sends and a stream follows.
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
    /// Every command, in SPA's order.
    const ALL: [Self; 3] = [Self::Suspend, Self::Pause, Self::Start];

    /// Its number (`enum spa_node_command`).
    const fn number(self) -> u32 {
        match self {
            Self::Suspend => 0,
            Self::Pause => 1,
            Self::Start => 2,
        }
    }

    /// The command as the object `Node::SendCommand` carries.
    #[must_use]
    pub fn value(self) -> Value {
        Value::Object(Object {
            kind: COMMAND_NODE,
            id: self.number(),
            properties: Vec::new(),
        })
    }

    /// The command `value` is, where it is a node's command of these; none
    /// where it is another -- a flush, a drain, one of a newer SPA --, which
    /// a node that follows none of them passes over.
    #[must_use]
    pub fn of(value: &Value) -> Option<Self> {
        match value {
            Value::Object(Object {
                kind: COMMAND_NODE,
                id,
                ..
            }) => Self::ALL
                .into_iter()
                .find(|command| command.number() == *id),
            _ => None,
        }
    }
}

/// A pixel's layout in a frame of raw video, [`PIXEL`] bytes each, as SPA
/// names them (`enum spa_video_format`): the bytes in memory's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// `SPA_VIDEO_FORMAT_RGBx`: red, green, blue, a byte unused.
    Rgbx,
    /// `SPA_VIDEO_FORMAT_RGBA`: red, green, blue, alpha.
    Rgba,
}

impl PixelFormat {
    /// Every layout offered, the first preferred: a frame of the screen
    /// has no alpha to carry.
    pub const OFFERED: [Self; 2] = [Self::Rgbx, Self::Rgba];

    /// Its number (`enum spa_video_format`).
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Rgbx => 7,
            Self::Rgba => 11,
        }
    }

    /// The layout of `number`, where it is one offered.
    #[must_use]
    pub fn of(number: u32) -> Option<Self> {
        Self::OFFERED
            .into_iter()
            .find(|format| format.number() == number)
    }
}

/// The raw video a port offers (its `EnumFormat`): one size, each layout of
/// [`PixelFormat::OFFERED`], the first preferred, and where a producer
/// offers it, frames at a varying rate up to the most it gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoOffer {
    /// The frame's width, in pixels.
    pub width: u32,
    /// The frame's height, in pixels.
    pub height: u32,
    /// The most frames a second, where the rate is offered: a producer's;
    /// a consumer takes the rate the producer gives.
    pub most_rate: Option<Fraction>,
}

impl VideoOffer {
    /// The offer as the parameter `EnumFormat`, as `pw_stream`'s producers
    /// write it: a choice of the layouts whose default is the preferred,
    /// and a rate that varies -- a nominal rate of nought -- from one frame
    /// a second up to the most.
    #[must_use]
    pub fn value(&self) -> Value {
        let layouts = std::iter::once(PixelFormat::OFFERED[0])
            .chain(PixelFormat::OFFERED)
            .map(PixelFormat::number)
            .collect();
        let mut properties = vec![
            property(FORMAT_MEDIA_TYPE, Value::Id(MEDIA_VIDEO)),
            property(FORMAT_MEDIA_SUBTYPE, Value::Id(MEDIA_RAW)),
            property(
                FORMAT_VIDEO_FORMAT,
                choice(ChoiceKind::Enum, Elements::Id(layouts)),
            ),
            property(
                FORMAT_VIDEO_SIZE,
                Value::Rectangle(Rectangle {
                    width: self.width,
                    height: self.height,
                }),
            ),
        ];
        if let Some(most) = self.most_rate {
            let least = Fraction {
                numerator: 1,
                denominator: 1,
            };
            let varying = Fraction {
                numerator: 0,
                denominator: 1,
            };
            properties.push(property(FORMAT_VIDEO_FRAMERATE, Value::Fraction(varying)));
            properties.push(property(
                FORMAT_VIDEO_MAX_FRAMERATE,
                choice(
                    ChoiceKind::Range,
                    Elements::Fraction(vec![most, least, most]),
                ),
            ));
        }
        object(OBJECT_FORMAT, ParamId::EnumFormat, properties)
    }
}

/// A format of raw video chosen (its `Format`): a layout and a size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoFormat {
    /// The pixels' layout.
    pub pixel: PixelFormat,
    /// The frame's width, in pixels.
    pub width: u32,
    /// The frame's height, in pixels.
    pub height: u32,
}

impl VideoFormat {
    /// The bytes of a row, where a row of the width counts its bytes in
    /// 32 bits.
    #[must_use]
    pub const fn stride(&self) -> Option<u32> {
        self.width.checked_mul(PIXEL)
    }

    /// The bytes of a frame, where a frame of the size counts its bytes in
    /// 32 bits, as SPA's buffers count them (`spa_chunk`).
    #[must_use]
    pub const fn size(&self) -> Option<u32> {
        match self.stride() {
            Some(stride) => stride.checked_mul(self.height),
            None => None,
        }
    }

    /// The format as the parameter `Format`.
    #[must_use]
    pub fn value(&self) -> Value {
        object(
            OBJECT_FORMAT,
            ParamId::Format,
            vec![
                property(FORMAT_MEDIA_TYPE, Value::Id(MEDIA_VIDEO)),
                property(FORMAT_MEDIA_SUBTYPE, Value::Id(MEDIA_RAW)),
                property(FORMAT_VIDEO_FORMAT, Value::Id(self.pixel.number())),
                property(
                    FORMAT_VIDEO_SIZE,
                    Value::Rectangle(Rectangle {
                        width: self.width,
                        height: self.height,
                    }),
                ),
            ],
        )
    }

    /// The format `value` chose, fixated: raw video of a layout of
    /// [`PixelFormat::OFFERED`] and a size, each value one -- or a choice
    /// of none, whose first value is its value, as SPA fixates a choice
    /// (`spa_pod_fixate`).
    ///
    /// # Errors
    ///
    /// [`Error`] where it is no format, holds no medium, layout or size, or
    /// one not fixated, is not raw video, or of a layout not offered.
    pub fn of(value: &Value) -> Result<Self, Error> {
        let keys = Keys::of(value, OBJECT_FORMAT)?;
        let fixed = |key| keys.required(key, fixed_id);
        if fixed(FORMAT_MEDIA_TYPE)? != MEDIA_VIDEO {
            return Err(Error::Unoffered(FORMAT_MEDIA_TYPE));
        }
        if fixed(FORMAT_MEDIA_SUBTYPE)? != MEDIA_RAW {
            return Err(Error::Unoffered(FORMAT_MEDIA_SUBTYPE));
        }
        let pixel = PixelFormat::of(fixed(FORMAT_VIDEO_FORMAT)?)
            .ok_or(Error::Unoffered(FORMAT_VIDEO_FORMAT))?;
        let size = keys.required(FORMAT_VIDEO_SIZE, fixed_rectangle)?;
        Ok(Self {
            pixel,
            width: size.width,
            height: size.height,
        })
    }
}

/// The parameter `Buffers` that asks for `counts` buffers -- the default,
/// the fewest and the most -- of one block each, of a frame of `format`
/// with its rows aligned to `align` bytes, in shared memory
/// (`SPA_DATA_MemFd`), as `pw_stream`'s producers ask; none where a frame
/// of the format counts its bytes past 32 bits.
#[must_use]
pub fn buffers(format: &VideoFormat, counts: [i32; 3], align: i32) -> Option<Value> {
    let size = i32::try_from(format.size()?).ok()?;
    let stride = i32::try_from(format.stride()?).ok()?;
    Some(object(
        OBJECT_BUFFERS,
        ParamId::Buffers,
        vec![
            property(
                BUFFERS_BUFFERS,
                choice(ChoiceKind::Range, Elements::Int(counts.to_vec())),
            ),
            property(BUFFERS_BLOCKS, Value::Int(1)),
            property(BUFFERS_SIZE, Value::Int(size)),
            property(BUFFERS_STRIDE, Value::Int(stride)),
            property(BUFFERS_ALIGN, Value::Int(align)),
            property(
                BUFFERS_DATA_TYPE,
                choice(
                    ChoiceKind::Flags,
                    Elements::Int(vec![1 << DATA_MEMORY_FILE]),
                ),
            ),
        ],
    ))
}

/// The parameter `Meta` that asks every buffer to carry its header
/// ([`META_HEADER`]): its time and sequence.
#[must_use]
pub fn header_meta() -> Value {
    object(
        OBJECT_META,
        ParamId::Meta,
        vec![
            property(META_TYPE, Value::Id(META_HEADER)),
            property(META_SIZE, Value::Int(HEADER_SIZE.cast_signed())),
        ],
    )
}

/// A choice of `kind` of `values`, of no flags.
const fn choice(kind: ChoiceKind, values: Elements) -> Value {
    Value::Choice(Choice {
        kind,
        flags: 0,
        values,
    })
}

/// The one value of `value`, an `Id` or a choice of none.
fn fixed_id(value: &Value) -> Option<u32> {
    match value {
        Value::Id(id) => Some(*id),
        Value::Choice(Choice {
            kind: ChoiceKind::None,
            values: Elements::Id(ids),
            ..
        }) => ids.first().copied(),
        _ => None,
    }
}

/// The one value of `value`, a `Rectangle` or a choice of none.
fn fixed_rectangle(value: &Value) -> Option<Rectangle> {
    match value {
        Value::Rectangle(rectangle) => Some(*rectangle),
        Value::Choice(Choice {
            kind: ChoiceKind::None,
            values: Elements::Rectangle(rectangles),
            ..
        }) => rectangles.first().copied(),
        _ => None,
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
        Availability, Channel, DspFormat, Error, NodeCommand, ParamId, PixelFormat, PortConfigMode,
        Profile, Props, Route, VideoFormat, VideoOffer, buffers, header_meta, port_config,
    };
    use crate::pod::{
        Choice, ChoiceKind, Elements, Fraction, Object, Property, Rectangle, Text, Value,
    };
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
            ParamId::EnumFormat,
            ParamId::Format,
            ParamId::Buffers,
            ParamId::Meta,
            ParamId::EnumProfile,
            ParamId::Profile,
            ParamId::EnumPortConfig,
            ParamId::PortConfig,
            ParamId::EnumRoute,
            ParamId::Route,
        ]
        .map(ParamId::number);
        assert_eq!(numbers, [2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13]);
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
            assert_eq!(NodeCommand::of(&command.value()), Some(command));
        }
    }

    /// Verifies: REQ-PIPEWIRE-15. Technique: partition. Oracle:
    /// specification -- `spa/node/command.h`: a node's command of each
    /// kind read, one it does not follow -- `Flush`, `RequestProcess`, a
    /// newer SPA's -- none, as is a command of another type or no object.
    #[test]
    fn a_node_s_command_is_read_and_one_it_does_not_follow_is_none() {
        assert_eq!(
            NodeCommand::of(&object(0x3_0002, 2, Vec::new())),
            Some(NodeCommand::Start)
        );
        for other in [
            object(0x3_0002, 5, Vec::new()),
            object(0x3_0002, 10, Vec::new()),
            object(0x3_0002, 99, Vec::new()),
            object(0x3_0001, 2, Vec::new()),
            Value::Int(2),
        ] {
            assert_eq!(NodeCommand::of(&other), None, "{other:?}");
        }
    }

    /// A choice of `kind`, of no flags.
    fn choice(kind: ChoiceKind, values: Elements) -> Value {
        Value::Choice(Choice {
            kind,
            flags: 0,
            values,
        })
    }

    /// The format `pixel` of `width` by `height`, its media `media` and
    /// subtype raw, as the daemon fixates one.
    fn video(media: Value, pixel: Value, size: Value) -> Value {
        object(
            0x4_0003,
            4,
            vec![
                property(1, media),
                property(2, Value::Id(1)),
                property(0x2_0001, pixel),
                property(0x2_0003, size),
            ],
        )
    }

    /// Verifies: REQ-PIPEWIRE-15. Technique: partition. Oracle:
    /// specification -- `spa/param/video/format-utils.h` as `pw_stream`'s
    /// producers write it: what a producer offers, of its most rate, and a
    /// consumer, of none; the format chosen; the buffers and the header
    /// asked for.
    #[test]
    fn a_video_offer_a_format_its_buffers_and_header_are_written_as_spa_s_builder_writes_them() {
        let most = Fraction {
            numerator: 60,
            denominator: 1,
        };
        let least = Fraction {
            numerator: 1,
            denominator: 1,
        };
        let size = Value::Rectangle(Rectangle {
            width: 4,
            height: 2,
        });
        let offered = [
            property(1, Value::Id(2)),
            property(2, Value::Id(1)),
            property(
                0x2_0001,
                choice(ChoiceKind::Enum, Elements::Id(vec![7, 7, 11])),
            ),
            property(0x2_0003, size.clone()),
        ];
        let consumer = VideoOffer {
            width: 4,
            height: 2,
            most_rate: None,
        };
        assert_eq!(consumer.value(), object(0x4_0003, 3, offered.to_vec()));
        let producer = VideoOffer {
            most_rate: Some(most),
            ..consumer
        };
        let mut rated = offered.to_vec();
        rated.push(property(
            0x2_0004,
            Value::Fraction(Fraction {
                numerator: 0,
                denominator: 1,
            }),
        ));
        rated.push(property(
            0x2_0005,
            choice(
                ChoiceKind::Range,
                Elements::Fraction(vec![most, least, most]),
            ),
        ));
        assert_eq!(producer.value(), object(0x4_0003, 3, rated));
        let format = VideoFormat {
            pixel: PixelFormat::Rgbx,
            width: 4,
            height: 2,
        };
        assert_eq!(
            format.value(),
            video(Value::Id(2), Value::Id(7), size.clone())
        );
        assert_eq!((format.stride(), format.size()), (Some(16), Some(32)));
        assert_eq!(
            buffers(&format, [4, 2, 16], 16),
            Some(object(
                0x4_0004,
                5,
                vec![
                    property(1, choice(ChoiceKind::Range, Elements::Int(vec![4, 2, 16]))),
                    property(2, Value::Int(1)),
                    property(3, Value::Int(32)),
                    property(4, Value::Int(16)),
                    property(5, Value::Int(16)),
                    property(6, choice(ChoiceKind::Flags, Elements::Int(vec![1 << 2]))),
                ]
            ))
        );
        assert_eq!(
            header_meta(),
            object(
                0x4_0005,
                6,
                vec![property(1, Value::Id(1)), property(2, Value::Int(32))]
            )
        );
    }

    /// Verifies: REQ-PIPEWIRE-15. Technique: boundary. Oracle:
    /// specification -- `spa_chunk` counts a frame's bytes in 32 bits: a
    /// frame of 2^30 bytes is asked buffers of; one whose row, or whose
    /// frame, counts past 32 bits has no stride or size, and no buffers.
    #[test]
    fn a_frame_counts_its_bytes_in_32_bits_and_one_past_them_asks_no_buffers() {
        let format = |width, height| VideoFormat {
            pixel: PixelFormat::Rgba,
            width,
            height,
        };
        let largest = format(16_384, 16_384);
        assert_eq!(largest.size(), Some(1 << 30));
        assert!(buffers(&largest, [4, 2, 16], 16).is_some());
        let row_past = format(1 << 30, 1);
        assert_eq!((row_past.stride(), row_past.size()), (None, None));
        let frame_past = format(1 << 16, 1 << 14);
        assert_eq!(frame_past.stride(), Some(1 << 18));
        assert_eq!(frame_past.size(), None);
        assert_eq!(buffers(&frame_past, [4, 2, 16], 16), None);
        // A frame counted in 32 bits whose bytes no `Int` holds.
        assert_eq!(buffers(&format(1 << 15, 1 << 14), [4, 2, 16], 16), None);
    }

    /// Verifies: REQ-PIPEWIRE-15. Technique: partition. Oracle:
    /// specification -- `spa_format_video_raw_parse` of a fixated format:
    /// each value one, or a choice of none; a format of another medium,
    /// of no layout, of a layout not offered or one not fixated, or no
    /// format, refused with the key it breaks.
    #[test]
    fn a_video_format_chosen_is_read_fixated_and_one_never_offered_is_refused() {
        let size = Value::Rectangle(Rectangle {
            width: 4,
            height: 2,
        });
        let chosen = VideoFormat {
            pixel: PixelFormat::Rgba,
            width: 4,
            height: 2,
        };
        assert_eq!(
            VideoFormat::of(&video(Value::Id(2), Value::Id(11), size.clone())),
            Ok(chosen)
        );
        let of_none = |values| choice(ChoiceKind::None, values);
        let fixated = video(
            of_none(Elements::Id(vec![2])),
            of_none(Elements::Id(vec![11, 7])),
            of_none(Elements::Rectangle(vec![Rectangle {
                width: 4,
                height: 2,
            }])),
        );
        assert_eq!(VideoFormat::of(&fixated), Ok(chosen));
        for (refused, error) in [
            (Value::Int(1), Error::Kind { expected: 0x4_0003 }),
            (
                video(Value::Id(1), Value::Id(11), size.clone()),
                Error::Unoffered(1),
            ),
            (
                video(Value::Id(2), Value::Id(15), size.clone()),
                Error::Unoffered(0x2_0001),
            ),
            (
                video(
                    Value::Id(2),
                    choice(ChoiceKind::Enum, Elements::Id(vec![7, 7, 11])),
                    size.clone(),
                ),
                Error::Type(0x2_0001),
            ),
            (
                video(Value::Id(2), Value::Int(11), size.clone()),
                Error::Type(0x2_0001),
            ),
            (
                video(Value::Id(2), Value::Id(11), Value::Int(4)),
                Error::Type(0x2_0003),
            ),
            (
                object(0x4_0003, 4, vec![property(1, Value::Id(2))]),
                Error::Missing(2),
            ),
            (
                object(
                    0x4_0003,
                    4,
                    vec![property(1, Value::Id(2)), property(2, Value::Id(2))],
                ),
                Error::Unoffered(2),
            ),
            (
                object(
                    0x4_0003,
                    4,
                    vec![
                        property(1, Value::Id(2)),
                        property(2, Value::Id(1)),
                        property(0x2_0003, size.clone()),
                    ],
                ),
                Error::Missing(0x2_0001),
            ),
            (
                object(
                    0x4_0003,
                    4,
                    vec![
                        property(1, Value::Id(2)),
                        property(2, Value::Id(1)),
                        property(0x2_0001, Value::Id(7)),
                    ],
                ),
                Error::Missing(0x2_0003),
            ),
        ] {
            assert_eq!(VideoFormat::of(&refused), Err(error), "{refused:?}");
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

        /// Verifies: REQ-PIPEWIRE-15. Technique: property. Oracle:
        /// round-trip -- a format written is read back as itself.
        #[test]
        fn a_video_format_written_reads_back_as_itself(
            rgba in any::<bool>(),
            width in any::<u32>(),
            height in any::<u32>(),
        ) {
            let pixel = if rgba { PixelFormat::Rgba } else { PixelFormat::Rgbx };
            let format = VideoFormat { pixel, width, height };
            let encoded = format.value().encode().expect("written");
            let read = crate::pod::read(&encoded).expect("read");
            prop_assert_eq!(VideoFormat::of(&read), Ok(format));
        }
    }
}
