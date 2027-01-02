// SPDX-License-Identifier: Apache-2.0

//! The `PulseAudio` native protocol, without a socket (decision 0241): its
//! packets written and read, as a client speaks it to PipeWire's
//! `PulseAudio` server (`pipewire-pulse`). The Settings' Sound page is its
//! first user and the settings daemon's sound function its second, which
//! the quick settings' volume speaks to (roadmap M22.12, M22.19); each
//! brings the connection of its own event loop, and this crate owns only
//! the bytes -- and where the server listens ([`socket`]), the one path
//! both reach it by -- and the one list of the devices a person chooses
//! among, each entry named as the desktop names a sound device
//! ([`choices`]), so that both show one device alike.
//!
//! A packet is a descriptor of five big-endian 32-bit words -- the
//! payload's length, its channel, two offsets and flags -- and a payload;
//! a command's payload is on the channel `0xffffffff`, a *tagstruct*: each
//! value preceded by a byte that says its type (`pulsecore/tagstruct.h`),
//! the command and its tag first. A reply carries the tag of the command it
//! answers; an event (`SUBSCRIBE_EVENT`) the tag `0xffffffff`. The fields of
//! a device's description depend on the protocol's version: the client
//! says the one it speaks as it authenticates ([`VERSION`]), the server its
//! own, and both write what the lower of the two has
//! (`pulse/introspect.c`'s readers, `pulsecore/protocol-native.c`'s
//! writers). Audio itself goes over the other channels, a stream's on the
//! channel its opening names ([`streams`]): a frame's descriptor says its
//! channel ([`frame`]), and a client that opened no stream refuses any but
//! the commands' ([`length`]).
//!
//! What a server sends is bounded: a payload longer than [`LIMIT`] is
//! refused before it is read, and every read checks the room left.
//!
//! The crate ports no code. It writes and reads the protocol as the servers
//! that speak it and the library that speaks it for clients define it:
//! `PulseAudio`'s `src/pulsecore/tagstruct.c` and `src/pulsecore/pstream.c`,
//! libpulse's `src/pulse/context.c`, `introspect.c` and `subscribe.c`, and
//! `PipeWire` 1.4's `src/modules/module-protocol-pulse/pulse-server.c`, read
//! for the wire format of version 35 and held to `PipeWire`'s server by the
//! Settings' tests.

#![forbid(unsafe_code)]

pub mod cards;
pub mod channels;
pub mod choices;
pub mod streams;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use channels::Position;

/// Where the server listens in the person's runtime directory `runtime`:
/// `pulse/native`, as libpulse finds it (`pulse/util.c`'s runtime path and
/// `PA_NATIVE_DEFAULT_UNIX_SOCKET`), where PipeWire's `pipewire-pulse`
/// listens by its socket unit.
#[must_use]
pub fn socket(runtime: &Path) -> PathBuf {
    runtime.join("pulse").join("native")
}

/// The protocol version spoken: `PulseAudio` 15's, which PipeWire's server
/// speaks, without shared memory or memfd (the two flags of its top bits
/// left clear).
pub const VERSION: u32 = 35;

/// The oldest version read: the one that added the ports' availability
/// groups and types to a device's description, 34; the reader knows no
/// older layout.
pub const OLDEST: u32 = 34;

/// The top byte of an authentication's version: flags, not the version.
const FLAGS: u32 = 0xff00_0000;

/// The length of a packet's descriptor.
pub const DESCRIPTOR: usize = 20;

/// The longest payload read: a list of a machine's devices is a few
/// kilobytes.
pub const LIMIT: usize = 1024 * 1024;

/// The channel a command is sent on.
const CONTROL: u32 = u32::MAX;

/// An index or a tag that names nothing.
pub const INVALID: u32 = u32::MAX;

/// The length of an authentication's cookie, which PipeWire's server does
/// not check and the client sends empty.
const COOKIE: usize = 256;

/// A volume of 100 percent: `PA_VOLUME_NORM`.
pub const NORM: u32 = 0x1_0000;

/// The commands used, by their numbers (`pulsecore/native-common.h`).
pub mod command {
    /// An error, answering a command.
    pub const ERROR: u32 = 0;
    /// A reply.
    pub const REPLY: u32 = 2;
    /// Opens a playback stream.
    pub const CREATE_PLAYBACK_STREAM: u32 = 3;
    /// Closes a playback stream.
    pub const DELETE_PLAYBACK_STREAM: u32 = 4;
    /// Opens a record stream.
    pub const CREATE_RECORD_STREAM: u32 = 5;
    /// Closes a record stream.
    pub const DELETE_RECORD_STREAM: u32 = 6;
    /// Authenticates, saying the version spoken.
    pub const AUTH: u32 = 8;
    /// Names the client.
    pub const SET_CLIENT_NAME: u32 = 9;
    /// Answers once what a playback stream holds has played.
    pub const DRAIN_PLAYBACK_STREAM: u32 = 12;
    /// The server's information: its default devices among it.
    pub const GET_SERVER_INFO: u32 = 20;
    /// Every sink.
    pub const GET_SINK_INFO_LIST: u32 = 22;
    /// Every source.
    pub const GET_SOURCE_INFO_LIST: u32 = 24;
    /// Every sink input: what plays to a sink.
    pub const GET_SINK_INPUT_INFO_LIST: u32 = 30;
    /// Every source output: what records from a source.
    pub const GET_SOURCE_OUTPUT_INFO_LIST: u32 = 32;
    /// Asks for events.
    pub const SUBSCRIBE: u32 = 35;
    /// Sets a sink's volume.
    pub const SET_SINK_VOLUME: u32 = 36;
    /// Sets a sink input's volume.
    pub const SET_SINK_INPUT_VOLUME: u32 = 37;
    /// Sets a source's volume.
    pub const SET_SOURCE_VOLUME: u32 = 38;
    /// Mutes a sink, or not.
    pub const SET_SINK_MUTE: u32 = 39;
    /// Mutes a source, or not.
    pub const SET_SOURCE_MUTE: u32 = 40;
    /// Chooses the default sink.
    pub const SET_DEFAULT_SINK: u32 = 44;
    /// Chooses the default source.
    pub const SET_DEFAULT_SOURCE: u32 = 45;
    /// The bytes the server asks a playback stream for.
    pub const REQUEST: u32 = 61;
    /// The server ended a playback stream.
    pub const PLAYBACK_STREAM_KILLED: u32 = 64;
    /// The server ended a record stream.
    pub const RECORD_STREAM_KILLED: u32 = 65;
    /// An event the server sends.
    pub const SUBSCRIBE_EVENT: u32 = 66;
    /// Mutes a sink input, or not.
    pub const SET_SINK_INPUT_MUTE: u32 = 69;
    /// Every card.
    pub const GET_CARD_INFO_LIST: u32 = 89;
    /// Chooses a card's profile.
    pub const SET_CARD_PROFILE: u32 = 90;
    /// Chooses a sink's port.
    pub const SET_SINK_PORT: u32 = 96;
    /// Chooses a source's port.
    pub const SET_SOURCE_PORT: u32 = 97;
    /// Sets a source output's volume.
    pub const SET_SOURCE_OUTPUT_VOLUME: u32 = 98;
    /// Mutes a source output, or not.
    pub const SET_SOURCE_OUTPUT_MUTE: u32 = 99;
}

/// What a subscription asks to be told of, a mask of the protocol's
/// (`pa_subscription_mask_t`): [`Events::DEVICES`], or [`Events::SOURCES`]
/// where a client follows the inputs alone, and with them
/// [`Events::RECORDINGS`] where a client follows what records,
/// [`Events::PLAYBACKS`] what plays and [`Events::CARDS`] the cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Events(u32);

impl Events {
    /// The sinks, the sources and the server's defaults
    /// (`PA_SUBSCRIPTION_MASK_SINK | SOURCE | SERVER`).
    pub const DEVICES: Self = Self(0x0001 | 0x0002 | 0x0080);

    /// The sources and the server's defaults, no sink: an output's volume
    /// moved says nothing (`PA_SUBSCRIPTION_MASK_SOURCE | SERVER`).
    pub const SOURCES: Self = Self(0x0002 | 0x0080);

    /// The source outputs: a recording begun or ended
    /// (`PA_SUBSCRIPTION_MASK_SOURCE_OUTPUT`).
    pub const RECORDINGS: Self = Self(0x0008);

    /// The sink inputs: something begun or ended playing
    /// (`PA_SUBSCRIPTION_MASK_SINK_INPUT`).
    pub const PLAYBACKS: Self = Self(0x0004);

    /// The cards: a profile chosen, a card come or gone
    /// (`PA_SUBSCRIPTION_MASK_CARD`).
    pub const CARDS: Self = Self(0x0200);

    /// These events and `other`'s.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The mask, as the protocol writes it.
    #[must_use]
    pub const fn mask(self) -> u32 {
        self.0
    }
}

/// The access error (`PA_ERR_ACCESS`): the server refuses this client.
pub const ACCESS: u32 = 1;

/// The tags of a tagstruct's values.
pub(crate) mod tag {
    /// A string.
    pub(crate) const STRING: u8 = b't';
    /// No string.
    pub(crate) const STRING_NULL: u8 = b'N';
    /// A 32-bit number.
    pub(crate) const U32: u8 = b'L';
    /// An 8-bit number.
    pub(crate) const U8: u8 = b'B';
    /// A sample format, channel count and rate.
    pub(crate) const SAMPLE_SPEC: u8 = b'a';
    /// Bytes of a length.
    pub(crate) const ARBITRARY: u8 = b'x';
    /// True.
    pub(crate) const TRUE: u8 = b'1';
    /// False.
    pub(crate) const FALSE: u8 = b'0';
    /// A time, in microseconds.
    pub(crate) const USEC: u8 = b'U';
    /// A signed 64-bit number.
    pub(crate) const S64: u8 = b'r';
    /// A channel map.
    pub(crate) const CHANNEL_MAP: u8 = b'm';
    /// A volume per channel.
    pub(crate) const CVOLUME: u8 = b'v';
    /// Properties.
    pub(crate) const PROPLIST: u8 = b'P';
    /// A volume.
    pub(crate) const VOLUME: u8 = b'V';
    /// A format and its properties.
    pub(crate) const FORMAT_INFO: u8 = b'f';
}

atomos_error::error! {
    /// Why a packet could not be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A payload longer than [`LIMIT`].
        #[error("a packet of {0} bytes, more than is read")]
        TooLong(usize),
        /// A packet on another channel than the commands': audio, which no
        /// stream was opened for.
        #[error("a packet on channel {0}, not the commands'")]
        Channel(u32),
        /// The payload ended before a value.
        #[error("the packet ends before its value at byte {0}")]
        Short(usize),
        /// A value of another type than the one read.
        #[error("byte {0} holds a value of type {1:#04x}, not {2:#04x}")]
        Type(usize, u8, u8),
        /// A value whose length is not the one announced before it.
        #[error("the value at byte {0} is not of the length announced")]
        Length(usize),
        /// A string that is not UTF-8, or is not ended.
        #[error("the string at byte {0} is not ended UTF-8")]
        String(usize),
        /// Bytes left after the last value.
        #[error("{0} bytes after the packet's last value")]
        Trailing(usize),
        /// A server older than the reader.
        #[error("the sound server speaks the protocol's version {0}, older than {OLDEST}")]
        Version(u32),
    }
}

/// What a device is: an output or an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// A sink: speakers, headphones.
    Output,
    /// A source: a microphone.
    Input,
}

impl From<Direction> for atomos_device_presentation::sound::Direction {
    /// The direction as the desktop's presentation of a sound device names
    /// it: a sink is an output, a source an input.
    fn from(direction: Direction) -> Self {
        match direction {
            Direction::Output => Self::Output,
            Direction::Input => Self::Input,
        }
    }
}

/// A request the client sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Authenticates, speaking [`VERSION`].
    Authenticate,
    /// Names the client by its properties.
    Name(BTreeMap<String, String>),
    /// Asks for the events named.
    Subscribe(Events),
    /// Asks for the server's information.
    Server,
    /// Asks for every device of a direction.
    Devices(Direction),
    /// Asks for every recording: each source output.
    Recordings,
    /// Asks for everything that plays: each sink input.
    Playbacks,
    /// Asks for every card.
    Cards,
    /// Sets the volume of the device named, a volume per channel.
    Volume(Direction, String, Vec<u32>),
    /// Mutes the device named, or not.
    Mute(Direction, String, bool),
    /// Chooses the device named as the default of its direction.
    Default(Direction, String),
    /// Chooses the port named of the device named.
    Port(Direction, String, String),
    /// Chooses the profile named of the card of the index.
    Profile(u32, String),
    /// Sets the volume of the stream of the index -- a sink input's for an
    /// output, a source output's for an input -- a volume per channel.
    StreamVolume(Direction, u32, Vec<u32>),
    /// Mutes the stream of the index, or not.
    StreamMute(Direction, u32, bool),
    /// Opens a record stream of the peaks of the device of a direction named
    /// ([`streams`]), for the application named.
    Peaks {
        /// The device's direction: an output's peaks are its monitor's.
        direction: Direction,
        /// The device's name.
        device: String,
        /// The application, its `application.id`.
        application: String,
    },
    /// Opens a playback stream of one channel to a position of the sink
    /// named ([`streams`]), for the application named.
    Playback {
        /// The sink's name.
        sink: String,
        /// Where the one channel sounds.
        position: Position,
        /// The samples' rate.
        rate: u32,
        /// How many bytes the sound is.
        bytes: u32,
        /// The application, its `application.id`.
        application: String,
    },
    /// Answers once what the playback stream of the channel holds has
    /// played.
    Drain(u32),
    /// Closes the stream of the channel: a playback stream's for an output,
    /// a record stream's for an input.
    Close(Direction, u32),
}

/// A tagstruct, written.
#[derive(Debug, Default)]
pub(crate) struct Written(pub(crate) Vec<u8>);

impl Written {
    /// An 8-bit number.
    pub(crate) fn byte(&mut self, value: u8) {
        self.0.push(tag::U8);
        self.0.push(value);
    }

    /// A signed 64-bit number.
    #[cfg(test)]
    pub(crate) fn signed(&mut self, value: i64) {
        self.0.push(tag::S64);
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    /// A sample specification: its format, its channels, its rate.
    pub(crate) fn sample_spec(&mut self, format: u8, channels: u8, rate: u32) {
        self.0.push(tag::SAMPLE_SPEC);
        self.0.push(format);
        self.0.push(channels);
        self.0.extend_from_slice(&rate.to_be_bytes());
    }

    /// A channel map: each channel's position, at most 255 channels.
    pub(crate) fn channel_map(&mut self, positions: &[Position]) {
        self.0.push(tag::CHANNEL_MAP);
        let positions = &positions[..positions.len().min(usize::from(u8::MAX))];
        self.0
            .push(u8::try_from(positions.len()).unwrap_or(u8::MAX));
        self.0.extend(positions.iter().map(|position| position.0));
    }

    /// A 32-bit number.
    pub(crate) fn number(&mut self, value: u32) {
        self.0.push(tag::U32);
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    /// A string.
    pub(crate) fn string(&mut self, value: &str) {
        self.0.push(tag::STRING);
        self.0.extend_from_slice(value.as_bytes());
        self.0.push(0);
    }

    /// No string.
    pub(crate) fn none(&mut self) {
        self.0.push(tag::STRING_NULL);
    }

    /// A truth.
    pub(crate) fn truth(&mut self, value: bool) {
        self.0.push(if value { tag::TRUE } else { tag::FALSE });
    }

    /// Bytes, with their length.
    pub(crate) fn bytes(&mut self, value: &[u8]) {
        self.0.push(tag::ARBITRARY);
        self.0
            .extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
        self.0.extend_from_slice(value);
    }

    /// A volume per channel, at most 255 channels.
    pub(crate) fn volumes(&mut self, value: &[u32]) {
        self.0.push(tag::CVOLUME);
        let channels = &value[..value.len().min(usize::from(u8::MAX))];
        self.0.push(u8::try_from(channels.len()).unwrap_or(u8::MAX));
        for volume in channels {
            self.0.extend_from_slice(&volume.to_be_bytes());
        }
    }

    /// Properties: each its key, its value's length and its value, a
    /// string's with its NUL, as `pa_proplist_sets` keeps it.
    pub(crate) fn properties(&mut self, value: &BTreeMap<String, String>) {
        self.0.push(tag::PROPLIST);
        for (key, text) in value {
            let mut held = text.as_bytes().to_vec();
            held.push(0);
            self.string(key);
            self.number(u32::try_from(held.len()).unwrap_or(u32::MAX));
            self.bytes(&held);
        }
        self.none();
    }
}

/// The command `request` is sent as.
const fn command_of(request: &Request) -> u32 {
    match request {
        Request::Authenticate => command::AUTH,
        Request::Name(_) => command::SET_CLIENT_NAME,
        Request::Subscribe(_) => command::SUBSCRIBE,
        Request::Server => command::GET_SERVER_INFO,
        Request::Devices(Direction::Output) => command::GET_SINK_INFO_LIST,
        Request::Devices(Direction::Input) => command::GET_SOURCE_INFO_LIST,
        Request::Recordings => command::GET_SOURCE_OUTPUT_INFO_LIST,
        Request::Playbacks => command::GET_SINK_INPUT_INFO_LIST,
        Request::Cards => command::GET_CARD_INFO_LIST,
        Request::Volume(Direction::Output, ..) => command::SET_SINK_VOLUME,
        Request::Volume(Direction::Input, ..) => command::SET_SOURCE_VOLUME,
        Request::Mute(Direction::Output, ..) => command::SET_SINK_MUTE,
        Request::Mute(Direction::Input, ..) => command::SET_SOURCE_MUTE,
        Request::Default(Direction::Output, _) => command::SET_DEFAULT_SINK,
        Request::Default(Direction::Input, _) => command::SET_DEFAULT_SOURCE,
        Request::Port(Direction::Output, ..) => command::SET_SINK_PORT,
        Request::Port(Direction::Input, ..) => command::SET_SOURCE_PORT,
        Request::Profile(..) => command::SET_CARD_PROFILE,
        Request::StreamVolume(Direction::Output, ..) => command::SET_SINK_INPUT_VOLUME,
        Request::StreamVolume(Direction::Input, ..) => command::SET_SOURCE_OUTPUT_VOLUME,
        Request::StreamMute(Direction::Output, ..) => command::SET_SINK_INPUT_MUTE,
        Request::StreamMute(Direction::Input, ..) => command::SET_SOURCE_OUTPUT_MUTE,
        Request::Peaks { .. } => command::CREATE_RECORD_STREAM,
        Request::Playback { .. } => command::CREATE_PLAYBACK_STREAM,
        Request::Drain(_) => command::DRAIN_PLAYBACK_STREAM,
        Request::Close(Direction::Output, _) => command::DELETE_PLAYBACK_STREAM,
        Request::Close(Direction::Input, _) => command::DELETE_RECORD_STREAM,
    }
}

/// `request` as a whole packet, its descriptor and its payload, tagged
/// `tag`.
#[must_use]
pub fn packet(request: &Request, tag: u32) -> Vec<u8> {
    let mut payload = Written::default();
    payload.number(command_of(request));
    payload.number(tag);
    match request {
        Request::Authenticate => {
            payload.number(VERSION);
            payload.bytes(&[0; COOKIE]);
        }
        Request::Name(properties) => payload.properties(properties),
        Request::Subscribe(events) => payload.number(events.mask()),
        // A device or a card is named, not indexed: its index is left
        // invalid, as `pa_context_set_sink_volume_by_name` leaves it.
        Request::Volume(_, name, volumes) => {
            payload.number(INVALID);
            payload.string(name);
            payload.volumes(volumes);
        }
        Request::Mute(_, name, muted) => {
            payload.number(INVALID);
            payload.string(name);
            payload.truth(*muted);
        }
        Request::Default(_, name) => payload.string(name),
        Request::Port(_, name, port) => {
            payload.number(INVALID);
            payload.string(name);
            payload.string(port);
        }
        // A card is indexed, as the device that names it names it.
        Request::Profile(card, profile) => {
            payload.number(*card);
            payload.none();
            payload.string(profile);
        }
        Request::StreamVolume(_, index, volumes) => {
            payload.number(*index);
            payload.volumes(volumes);
        }
        Request::StreamMute(_, index, muted) => {
            payload.number(*index);
            payload.truth(*muted);
        }
        Request::Peaks {
            direction,
            device,
            application,
        } => streams::peaks(&mut payload, *direction, device, application),
        Request::Playback {
            sink,
            position,
            rate,
            bytes,
            application,
        } => streams::playback(&mut payload, sink, *position, *rate, *bytes, application),
        Request::Drain(channel) | Request::Close(_, channel) => payload.number(*channel),
        Request::Server
        | Request::Devices(_)
        | Request::Recordings
        | Request::Playbacks
        | Request::Cards => {}
    }
    let mut packet = Vec::with_capacity(DESCRIPTOR + payload.0.len());
    for word in [
        u32::try_from(payload.0.len()).unwrap_or(u32::MAX),
        CONTROL,
        0,
        0,
        0,
    ] {
        packet.extend_from_slice(&word.to_be_bytes());
    }
    packet.extend_from_slice(&payload.0);
    packet
}

/// What a frame's descriptor announces: the channel its payload is on and
/// the payload's length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    /// The channel: the commands' ([`streams::commands`]), or a stream's.
    pub channel: u32,
    /// The payload's length.
    pub length: usize,
}

/// The frame a `descriptor` announces, of a client that opened streams.
///
/// # Errors
///
/// [`Error::TooLong`] for a payload longer than [`LIMIT`].
pub fn frame(descriptor: &[u8; DESCRIPTOR]) -> Result<Frame, Error> {
    let word = |at: usize| {
        u32::from_be_bytes([
            descriptor[at],
            descriptor[at + 1],
            descriptor[at + 2],
            descriptor[at + 3],
        ])
    };
    let length = usize::try_from(word(0)).unwrap_or(usize::MAX);
    if length > LIMIT {
        return Err(Error::TooLong(length));
    }
    Ok(Frame {
        channel: word(4),
        length,
    })
}

/// The length of the payload a packet's `descriptor` announces, of a
/// client that opened no stream: every frame a command's.
///
/// # Errors
///
/// [`Error::Channel`] for a packet that is no command's,
/// [`Error::TooLong`] for one longer than [`LIMIT`].
pub fn length(descriptor: &[u8; DESCRIPTOR]) -> Result<usize, Error> {
    let frame = frame(descriptor)?;
    if !streams::commands(frame.channel) {
        return Err(Error::Channel(frame.channel));
    }
    Ok(frame.length)
}

/// A packet the server sent, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    /// A reply to the command tagged `tag`, its values after the tag.
    Reply {
        /// The command's tag.
        tag: u32,
        /// The reply's values.
        values: Vec<u8>,
    },
    /// An error answering the command tagged `tag`.
    Failed {
        /// The command's tag.
        tag: u32,
        /// The error's number (`pa_error_code`).
        code: u32,
    },
    /// Something changed: one of the sinks, the sources or the server's
    /// defaults.
    Event,
    /// The playback stream of `channel` asks for `length` bytes more.
    Request {
        /// The stream's channel.
        channel: u32,
        /// How many bytes it asks for.
        length: u32,
    },
    /// The server ended the stream of `direction` on `channel`: its device
    /// went. A playback stream's channels and a record stream's are
    /// counted apart (`protocol-native.c`'s two index sets).
    Killed {
        /// The stream's direction: a playback stream's is an output.
        direction: Direction,
        /// The stream's channel.
        channel: u32,
    },
    /// A command the client does not take, which it passes over.
    Other(u32),
}

/// A tagstruct, read.
pub(crate) struct Read<'a> {
    /// The bytes.
    bytes: &'a [u8],
    /// Where the next value begins.
    at: usize,
}

impl<'a> Read<'a> {
    /// `bytes`, from their start.
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// Whether every byte was read.
    pub(crate) const fn done(&self) -> bool {
        self.at >= self.bytes.len()
    }

    /// The next `count` bytes.
    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let end = self
            .at
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(Error::Short(self.at))?;
        let taken = &self.bytes[self.at..end];
        self.at = end;
        Ok(taken)
    }

    /// The next value's type, which must be `expected`.
    fn tagged(&mut self, expected: u8) -> Result<(), Error> {
        let at = self.at;
        let found = self.take(1)?[0];
        if found == expected {
            Ok(())
        } else {
            Err(Error::Type(at, found, expected))
        }
    }

    /// A word, untagged.
    fn word(&mut self) -> Result<u32, Error> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// A 32-bit number.
    pub(crate) fn number(&mut self) -> Result<u32, Error> {
        self.tagged(tag::U32)?;
        self.word()
    }

    /// An 8-bit number.
    pub(crate) fn byte(&mut self) -> Result<u8, Error> {
        self.tagged(tag::U8)?;
        Ok(self.take(1)?[0])
    }

    /// A string, or none.
    pub(crate) fn string(&mut self) -> Result<Option<String>, Error> {
        let at = self.at;
        if self.bytes.get(at) == Some(&tag::STRING_NULL) {
            self.at += 1;
            return Ok(None);
        }
        self.tagged(tag::STRING)?;
        let rest = &self.bytes[self.at..];
        let end = rest
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(Error::String(at))?;
        let text = std::str::from_utf8(&rest[..end]).map_err(|_| Error::String(at))?;
        self.at += end + 1;
        Ok(Some(text.to_owned()))
    }

    /// A truth.
    pub(crate) fn truth(&mut self) -> Result<bool, Error> {
        let at = self.at;
        match self.take(1)?[0] {
            tag::TRUE => Ok(true),
            tag::FALSE => Ok(false),
            found => Err(Error::Type(at, found, tag::TRUE)),
        }
    }

    /// A 64-bit number, of `kind`, passed over.
    pub(crate) fn wide(&mut self, kind: u8) -> Result<(), Error> {
        self.tagged(kind)?;
        self.take(8).map(|_| ())
    }

    /// A signed 64-bit number, passed over.
    pub(crate) fn signed(&mut self) -> Result<(), Error> {
        self.wide(tag::S64)
    }

    /// A sample specification, passed over: format, channels, rate.
    pub(crate) fn sample_spec(&mut self) -> Result<(), Error> {
        self.tagged(tag::SAMPLE_SPEC)?;
        self.take(6).map(|_| ())
    }

    /// A channel map: each channel's position.
    pub(crate) fn channel_map(&mut self) -> Result<Vec<Position>, Error> {
        self.tagged(tag::CHANNEL_MAP)?;
        let channels = self.take(1)?[0];
        Ok(self
            .take(usize::from(channels))?
            .iter()
            .map(|position| Position(*position))
            .collect())
    }

    /// A volume per channel.
    pub(crate) fn volumes(&mut self) -> Result<Vec<u32>, Error> {
        self.tagged(tag::CVOLUME)?;
        let channels = self.take(1)?[0];
        (0..channels).map(|_| self.word()).collect()
    }

    /// A volume, passed over.
    pub(crate) fn volume(&mut self) -> Result<(), Error> {
        self.tagged(tag::VOLUME)?;
        self.word().map(|_| ())
    }

    /// Properties: those whose value is a string, by their keys.
    pub(crate) fn properties(&mut self) -> Result<BTreeMap<String, String>, Error> {
        self.tagged(tag::PROPLIST)?;
        let mut properties = BTreeMap::new();
        while let Some(key) = self.string()? {
            let length = self.number()?;
            self.tagged(tag::ARBITRARY)?;
            let at = self.at;
            if self.word()? != length {
                return Err(Error::Length(at));
            }
            let value = self.take(usize::try_from(length).unwrap_or(usize::MAX))?;
            if let Some(text) = value
                .strip_suffix(&[0])
                .and_then(|text| std::str::from_utf8(text).ok())
            {
                properties.insert(key, text.to_owned());
            }
        }
        Ok(properties)
    }

    /// A format and its properties, passed over.
    pub(crate) fn format(&mut self) -> Result<(), Error> {
        self.tagged(tag::FORMAT_INFO)?;
        self.byte()?;
        self.properties().map(|_| ())
    }

    /// Whether every value was read.
    pub(crate) fn ended(&self) -> Result<(), Error> {
        match self.bytes.len() - self.at {
            0 => Ok(()),
            left => Err(Error::Trailing(left)),
        }
    }
}

/// The packet `payload` holds.
///
/// # Errors
///
/// [`Error`] where it is no command's tagstruct.
pub fn read(payload: &[u8]) -> Result<Packet, Error> {
    let mut read = Read::new(payload);
    let command = read.number()?;
    let tag = read.number()?;
    Ok(match command {
        command::REPLY => Packet::Reply {
            tag,
            values: payload[read.at..].to_vec(),
        },
        command::ERROR => {
            let code = read.number()?;
            read.ended()?;
            Packet::Failed { tag, code }
        }
        command::SUBSCRIBE_EVENT => {
            read.number()?;
            read.number()?;
            read.ended()?;
            Packet::Event
        }
        command::REQUEST => {
            let channel = read.number()?;
            let length = read.number()?;
            read.ended()?;
            Packet::Request { channel, length }
        }
        command::PLAYBACK_STREAM_KILLED | command::RECORD_STREAM_KILLED => {
            let channel = read.number()?;
            read.ended()?;
            let direction = if command == command::PLAYBACK_STREAM_KILLED {
                Direction::Output
            } else {
                Direction::Input
            };
            Packet::Killed { direction, channel }
        }
        other => Packet::Other(other),
    })
}

/// The version a reply to [`Request::Authenticate`] states, its flags
/// cleared: the one both sides write is the lower of it and [`VERSION`].
///
/// # Errors
///
/// [`Error`] where the reply is not one, or the server is older than
/// [`OLDEST`].
pub fn version(values: &[u8]) -> Result<u32, Error> {
    let mut read = Read::new(values);
    let version = read.number()? & !FLAGS;
    read.ended()?;
    if version < OLDEST {
        return Err(Error::Version(version));
    }
    Ok(version.min(VERSION))
}

/// The client's index a reply to [`Request::Name`] states, which it is
/// read for alone: a reply that is one.
///
/// # Errors
///
/// [`Error`] where the reply is not one.
pub fn named(values: &[u8]) -> Result<u32, Error> {
    let mut read = Read::new(values);
    let index = read.number()?;
    read.ended()?;
    Ok(index)
}

/// A reply without values: an acknowledgement.
///
/// # Errors
///
/// [`Error::Trailing`] where it has values.
pub fn acknowledged(values: &[u8]) -> Result<(), Error> {
    Read::new(values).ended()
}

/// The server's default devices, by their names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Defaults {
    /// The default sink's name, where there is one.
    pub output: Option<String>,
    /// The default source's name, where there is one.
    pub input: Option<String>,
}

/// The defaults a reply to [`Request::Server`] states.
///
/// # Errors
///
/// [`Error`] where the reply is not one.
pub fn defaults(values: &[u8]) -> Result<Defaults, Error> {
    let mut read = Read::new(values);
    // The server's name, version, user and host.
    for _ in 0..4 {
        read.string()?;
    }
    read.sample_spec()?;
    let output = read.string()?;
    let input = read.string()?;
    read.number()?;
    read.channel_map()?;
    read.ended()?;
    Ok(Defaults { output, input })
}

/// Whether a port can be used: the protocol's `pa_port_available_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// The server cannot tell: a port without jack detection.
    Unknown,
    /// Not: nothing is plugged into its jack.
    No,
    /// Yes: something is plugged in.
    Yes,
}

impl Availability {
    /// The availability of the protocol's number: anything but 1 and 2 is
    /// unknown.
    #[must_use]
    pub const fn of(number: u32) -> Self {
        match number {
            1 => Self::No,
            2 => Self::Yes,
            _ => Self::Unknown,
        }
    }
}

/// A port of a device: a connector it sounds or listens through --
/// speakers, a headphone jack, a microphone jack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    /// Its name, which choosing it names.
    pub name: String,
    /// What a person is shown.
    pub description: String,
    /// Whether it can be used.
    pub available: Availability,
}

/// A device, as the Sound page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its name, which the server knows it by.
    pub name: String,
    /// What a person is shown.
    pub description: String,
    /// Its volume, per channel.
    pub volumes: Vec<u32>,
    /// Where each channel sounds, in the volumes' order.
    pub positions: Vec<Position>,
    /// Whether it is muted.
    pub muted: bool,
    /// Whether it is a source that only listens to a sink: a monitor,
    /// which upstream does not offer as an input. Never a sink.
    pub monitor: bool,
    /// The index of its card, where it has one.
    pub card: Option<u32>,
    /// Its ports.
    pub ports: Vec<Port>,
    /// The name of its active port, where it has ports:
    /// `analog-output-headphones`, `analog-output-speaker`.
    pub port: Option<String>,
    /// What it is built as, its `device.form_factor` property where it says
    /// one: `headphone`, `headset`, `speaker`, `internal`.
    pub form_factor: Option<String>,
}

/// The devices of `direction` a reply to [`Request::Devices`] lists, as
/// a version of [`OLDEST`] or later writes them -- [`version`] refuses an
/// older server.
///
/// # Errors
///
/// [`Error`] where the reply is not a list of devices.
pub fn devices(values: &[u8], direction: Direction) -> Result<Vec<Device>, Error> {
    let mut read = Read::new(values);
    let mut devices = Vec::new();
    while !read.done() {
        devices.push(device(&mut read, direction)?);
    }
    Ok(devices)
}

/// One device of a list: a sink's or a source's fields, which are the
/// same but for the meaning of the monitor's.
fn device(read: &mut Read<'_>, direction: Direction) -> Result<Device, Error> {
    // Its index.
    read.number()?;
    let name = read.string()?.unwrap_or_default();
    let description = read.string()?.unwrap_or_default();
    read.sample_spec()?;
    let positions = read.channel_map()?;
    // The module that owns it.
    read.number()?;
    let volumes = read.volumes()?;
    let muted = read.truth()?;
    // A sink's monitor, or the sink a source is the monitor of, and its
    // name.
    let monitor = read.number()?;
    read.string()?;
    read.wide(tag::USEC)?;
    // The driver, the flags, the properties, the configured latency.
    read.string()?;
    read.number()?;
    let mut properties = read.properties()?;
    read.wide(tag::USEC)?;
    read.volume()?;
    // The state, the volume's steps, the card, the ports.
    read.number()?;
    read.number()?;
    let card = read.number()?;
    let count = read.number()?;
    let mut ports = Vec::new();
    // Each port's name, description, priority, availability, availability
    // group and type.
    for _ in 0..count {
        let name = read.string()?.unwrap_or_default();
        let description = read.string()?.unwrap_or_default();
        read.number()?;
        let available = Availability::of(read.number()?);
        read.string()?;
        read.number()?;
        ports.push(Port {
            name,
            description,
            available,
        });
    }
    let port = read.string()?;
    let formats = read.byte()?;
    for _ in 0..formats {
        read.format()?;
    }
    // A sink's monitor is the source that listens to it; a source's says
    // which sink it listens to, `INVALID` for none.
    Ok(Device {
        name,
        description,
        volumes,
        positions,
        muted,
        monitor: direction == Direction::Input && monitor != INVALID,
        card: (card != INVALID).then_some(card),
        ports,
        port,
        form_factor: properties.remove("device.form_factor"),
    })
}

/// The level of `volumes` in percent of [`NORM`]: its loudest channel's,
/// rounded, at most 100, as upstream's slider stops at 100 percent unless
/// a person allows more.
#[must_use]
pub fn percent(volumes: &[u32]) -> u8 {
    let loudest = u64::from(volumes.iter().copied().max().unwrap_or(0));
    let percent = (loudest * 100 + u64::from(NORM) / 2) / u64::from(NORM);
    u8::try_from(percent.min(100)).unwrap_or(100)
}

/// `volumes` scaled so that their loudest channel is at `percent` of
/// [`NORM`], each channel in proportion -- the balance kept, as
/// `pa_cvolume_scale` keeps it; every channel at `percent` where all are
/// silent.
#[must_use]
pub fn scaled(volumes: &[u32], percent: u8) -> Vec<u32> {
    let target = u64::from(NORM) * u64::from(percent.min(100)) / 100;
    let loudest = u64::from(volumes.iter().copied().max().unwrap_or(0));
    volumes
        .iter()
        .map(|volume| {
            let scaled = (u64::from(*volume) * target)
                .checked_div(loudest)
                .unwrap_or(target);
            u32::try_from(scaled).unwrap_or(NORM)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::{
        Availability, DESCRIPTOR, Defaults, Device, Direction, Error, Events, Frame, INVALID,
        LIMIT, NORM, OLDEST, Packet, Port, Position, Request, VERSION, Written, acknowledged,
        command, defaults, devices, frame, length, named, packet, percent, read, scaled, socket,
        tag, version,
    };

    /// The payload of `packet`, its descriptor checked.
    fn payload(packet: &[u8]) -> &[u8] {
        let descriptor: [u8; DESCRIPTOR] = packet[..DESCRIPTOR]
            .try_into()
            .unwrap_or_else(|_| panic!("no descriptor"));
        let announced =
            length(&descriptor).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(announced, packet.len() - DESCRIPTOR);
        &packet[DESCRIPTOR..]
    }

    /// A server's sink or source, as `pulsecore/protocol-native.c` writes
    /// it at version 35: one port, one format.
    fn written_device(name: &str, volumes: &[u32], muted: bool, monitor: u32) -> Vec<u8> {
        let mut written = Written::default();
        written.number(7);
        written.string(name);
        written.string(&format!("{name} described"));
        written
            .0
            .extend_from_slice(&[tag::SAMPLE_SPEC, 3, 2, 0, 0, 0xbb, 0x80]);
        written.0.extend_from_slice(&[tag::CHANNEL_MAP, 2, 1, 2]);
        written.number(INVALID);
        written.volumes(volumes);
        written.truth(muted);
        written.number(monitor);
        written.none();
        written.0.push(tag::USEC);
        written.0.extend_from_slice(&0_u64.to_be_bytes());
        written.string("PipeWire");
        written.number(0);
        let mut properties = BTreeMap::new();
        properties.insert(String::from("device.class"), String::from("sound"));
        properties.insert(String::from("device.form_factor"), String::from("internal"));
        written.properties(&properties);
        written.0.push(tag::USEC);
        written.0.extend_from_slice(&0_u64.to_be_bytes());
        written.0.push(tag::VOLUME);
        written.0.extend_from_slice(&NORM.to_be_bytes());
        written.number(0);
        written.number(NORM + 1);
        written.number(3);
        written.number(1);
        written.string("analog-output-speaker");
        written.string("Speakers");
        written.number(100);
        written.number(2);
        written.none();
        written.number(0);
        written.string("analog-output-speaker");
        written
            .0
            .extend_from_slice(&[tag::U8, 1, tag::FORMAT_INFO, tag::U8, 1]);
        written.properties(&BTreeMap::new());
        written.0
    }

    #[test]
    fn the_server_listens_where_libpulse_finds_it() {
        // Oracle: libpulse's runtime path, `$XDG_RUNTIME_DIR/pulse`, and its
        // socket's name in it, `native`.
        assert_eq!(
            socket(std::path::Path::new("/run/user/1000")),
            std::path::Path::new("/run/user/1000/pulse/native")
        );
    }

    #[test]
    fn a_request_is_one_packet_of_a_command_and_its_tag() {
        let sent = packet(&Request::Authenticate, 0);
        let mut expected = Written::default();
        expected.number(command::AUTH);
        expected.number(0);
        expected.number(VERSION);
        expected.bytes(&[0; 256]);
        assert_eq!(payload(&sent), expected.0);
        assert_eq!(
            &sent[..DESCRIPTOR],
            &[
                0, 0, 1, 20, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
    }

    #[test]
    fn every_request_says_its_command() {
        let name = String::from("alsa_output.pci");
        let requests = [
            (Request::Name(BTreeMap::new()), command::SET_CLIENT_NAME),
            (Request::Subscribe(Events::DEVICES), command::SUBSCRIBE),
            (Request::Recordings, command::GET_SOURCE_OUTPUT_INFO_LIST),
            (Request::Server, command::GET_SERVER_INFO),
            (
                Request::Devices(Direction::Output),
                command::GET_SINK_INFO_LIST,
            ),
            (
                Request::Devices(Direction::Input),
                command::GET_SOURCE_INFO_LIST,
            ),
            (
                Request::Volume(Direction::Output, name.clone(), vec![NORM]),
                command::SET_SINK_VOLUME,
            ),
            (
                Request::Volume(Direction::Input, name.clone(), vec![NORM]),
                command::SET_SOURCE_VOLUME,
            ),
            (
                Request::Mute(Direction::Output, name.clone(), true),
                command::SET_SINK_MUTE,
            ),
            (
                Request::Mute(Direction::Input, name.clone(), false),
                command::SET_SOURCE_MUTE,
            ),
            (
                Request::Default(Direction::Output, name.clone()),
                command::SET_DEFAULT_SINK,
            ),
            (
                Request::Default(Direction::Input, name.clone()),
                command::SET_DEFAULT_SOURCE,
            ),
            (Request::Playbacks, command::GET_SINK_INPUT_INFO_LIST),
            (Request::Cards, command::GET_CARD_INFO_LIST),
            (
                Request::Port(Direction::Output, name.clone(), name.clone()),
                command::SET_SINK_PORT,
            ),
            (
                Request::Port(Direction::Input, name.clone(), name.clone()),
                command::SET_SOURCE_PORT,
            ),
            (Request::Profile(3, name.clone()), command::SET_CARD_PROFILE),
            (
                Request::StreamVolume(Direction::Output, 4, vec![NORM]),
                command::SET_SINK_INPUT_VOLUME,
            ),
            (
                Request::StreamVolume(Direction::Input, 4, vec![NORM]),
                command::SET_SOURCE_OUTPUT_VOLUME,
            ),
            (
                Request::StreamMute(Direction::Output, 4, true),
                command::SET_SINK_INPUT_MUTE,
            ),
            (
                Request::StreamMute(Direction::Input, 4, true),
                command::SET_SOURCE_OUTPUT_MUTE,
            ),
            (
                Request::Peaks {
                    direction: Direction::Input,
                    device: name.clone(),
                    application: name.clone(),
                },
                command::CREATE_RECORD_STREAM,
            ),
            (
                Request::Playback {
                    sink: name.clone(),
                    position: Position::FRONT_LEFT,
                    rate: 48_000,
                    bytes: 4,
                    application: name.clone(),
                },
                command::CREATE_PLAYBACK_STREAM,
            ),
            (Request::Drain(2), command::DRAIN_PLAYBACK_STREAM),
            (
                Request::Close(Direction::Output, 2),
                command::DELETE_PLAYBACK_STREAM,
            ),
            (
                Request::Close(Direction::Input, 2),
                command::DELETE_RECORD_STREAM,
            ),
        ];
        for (request, expected) in requests {
            let sent = packet(&request, 9);
            let mut written = Written::default();
            written.number(expected);
            written.number(9);
            assert!(payload(&sent).starts_with(&written.0), "{request:?}");
        }
    }

    #[test]
    fn a_device_is_named_and_its_values_follow() {
        let sent = packet(
            &Request::Volume(Direction::Output, String::from("sink"), vec![1, 2]),
            4,
        );
        let mut written = Written::default();
        written.number(command::SET_SINK_VOLUME);
        written.number(4);
        written.number(INVALID);
        written.string("sink");
        written.volumes(&[1, 2]);
        assert_eq!(payload(&sent), written.0);
        let sent = packet(
            &Request::Mute(Direction::Input, String::from("mic"), true),
            5,
        );
        assert!(payload(&sent).ends_with(&[tag::STRING, b'm', b'i', b'c', 0, tag::TRUE]));
        let sent = packet(
            &Request::Mute(Direction::Input, String::from("mic"), false),
            5,
        );
        assert!(payload(&sent).ends_with(&[tag::FALSE]));
        let sent = packet(&Request::Default(Direction::Output, String::from("s")), 6);
        assert!(payload(&sent).ends_with(&[tag::U32, 0, 0, 0, 6, tag::STRING, b's', 0]));
        let sent = packet(&Request::Subscribe(Events::DEVICES), 1);
        assert!(payload(&sent).ends_with(&[tag::U32, 0, 0, 0, 0x83]));
        // PA_SUBSCRIPTION_MASK_SINK | SOURCE | SOURCE_OUTPUT | SERVER.
        let sent = packet(
            &Request::Subscribe(Events::DEVICES.and(Events::RECORDINGS)),
            1,
        );
        assert!(payload(&sent).ends_with(&[tag::U32, 0, 0, 0, 0x8b]));
        // PA_SUBSCRIPTION_MASK_SOURCE | SERVER | CARD.
        let sent = packet(&Request::Subscribe(Events::SOURCES.and(Events::CARDS)), 1);
        assert!(payload(&sent).ends_with(&[tag::U32, 0, 0, 0x02, 0x82]));
    }

    #[test]
    fn a_client_names_itself_by_string_properties() {
        let mut properties = BTreeMap::new();
        properties.insert(String::from("application.name"), String::from("Settings"));
        let sent = packet(&Request::Name(properties), 1);
        let mut written = Written::default();
        written.number(command::SET_CLIENT_NAME);
        written.number(1);
        written.0.push(tag::PROPLIST);
        written.string("application.name");
        written.number(9);
        written.bytes(b"Settings\0");
        written.none();
        assert_eq!(payload(&sent), written.0);
        // The client's index is the reply's one value.
        let mut reply = Written::default();
        reply.number(12);
        assert_eq!(named(&reply.0), Ok(12));
    }

    #[test]
    fn a_frame_says_its_channel_where_streams_are_open() {
        let mut descriptor = [0_u8; DESCRIPTOR];
        descriptor[0..4].copy_from_slice(&4_u32.to_be_bytes());
        descriptor[4..8].copy_from_slice(&3_u32.to_be_bytes());
        assert_eq!(
            frame(&descriptor),
            Ok(Frame {
                channel: 3,
                length: 4
            })
        );
        let too_long = u32::try_from(LIMIT + 1).unwrap_or(u32::MAX);
        descriptor[0..4].copy_from_slice(&too_long.to_be_bytes());
        assert_eq!(frame(&descriptor), Err(Error::TooLong(LIMIT + 1)));
    }

    #[test]
    fn a_request_of_a_port_a_profile_or_a_stream_names_it_as_the_server_reads_it() {
        // Oracle: pulse-server.c's do_set_port, do_set_profile and
        // do_set_stream_volume and do_set_stream_mute at version 35.
        let sent = packet(
            &Request::Port(Direction::Output, String::from("s"), String::from("p")),
            1,
        );
        assert!(payload(&sent).ends_with(&[
            tag::U32,
            0xff,
            0xff,
            0xff,
            0xff,
            b't',
            b's',
            0,
            b't',
            b'p',
            0
        ]));
        let sent = packet(&Request::Profile(3, String::from("off")), 1);
        assert!(payload(&sent).ends_with(&[tag::U32, 0, 0, 0, 3, b'N', b't', b'o', b'f', b'f', 0]));
        let sent = packet(&Request::StreamVolume(Direction::Input, 4, vec![7]), 1);
        assert!(payload(&sent).ends_with(&[tag::U32, 0, 0, 0, 4, b'v', 1, 0, 0, 0, 7]));
        let sent = packet(&Request::StreamMute(Direction::Output, 4, false), 1);
        assert!(payload(&sent).ends_with(&[tag::U32, 0, 0, 0, 4, b'0']));
        let sent = packet(&Request::Close(Direction::Input, 6), 1);
        assert!(payload(&sent).ends_with(&[tag::U32, 0, 0, 0, 1, tag::U32, 0, 0, 0, 6]));
        // An output's peaks are its monitor's, and it is not kept awake.
        let peaks = |direction| {
            payload(&packet(
                &Request::Peaks {
                    direction,
                    device: String::from("s"),
                    application: String::from("a"),
                },
                1,
            ))
            .to_vec()
        };
        let output = peaks(Direction::Output);
        assert!(output.windows(11).any(|window| window == b"ts.monitor\0"));
        let input = peaks(Direction::Input);
        assert!(input.windows(3).any(|window| window == b"ts\0"));
        assert_eq!(output.len(), input.len() + 8);
    }

    #[test]
    fn a_descriptor_of_another_channel_or_too_long_is_refused() {
        let mut descriptor = [0_u8; DESCRIPTOR];
        descriptor[4..8].copy_from_slice(&3_u32.to_be_bytes());
        assert_eq!(length(&descriptor), Err(Error::Channel(3)));
        descriptor[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        let too_long = u32::try_from(LIMIT + 1).unwrap_or(u32::MAX);
        descriptor[0..4].copy_from_slice(&too_long.to_be_bytes());
        assert_eq!(length(&descriptor), Err(Error::TooLong(LIMIT + 1)));
    }

    #[test]
    fn replies_errors_and_events_are_told_apart() {
        let mut reply = Written::default();
        reply.number(command::REPLY);
        reply.number(3);
        reply.number(VERSION);
        let mut values = Written::default();
        values.number(VERSION);
        assert_eq!(
            read(&reply.0),
            Ok(Packet::Reply {
                tag: 3,
                values: values.0
            })
        );
        let mut failed = Written::default();
        failed.number(command::ERROR);
        failed.number(4);
        failed.number(super::ACCESS);
        assert_eq!(
            read(&failed.0),
            Ok(Packet::Failed {
                tag: 4,
                code: super::ACCESS
            })
        );
        let mut event = Written::default();
        event.number(command::SUBSCRIBE_EVENT);
        event.number(INVALID);
        event.number(0x10);
        event.number(2);
        assert_eq!(read(&event.0), Ok(Packet::Event));
        let mut other = Written::default();
        other.number(command::SET_CLIENT_NAME);
        other.number(INVALID);
        assert_eq!(read(&other.0), Ok(Packet::Other(command::SET_CLIENT_NAME)));
        let mut asked = Written::default();
        asked.number(command::REQUEST);
        asked.number(INVALID);
        asked.number(2);
        asked.number(4096);
        assert_eq!(
            read(&asked.0),
            Ok(Packet::Request {
                channel: 2,
                length: 4096
            })
        );
        for (killed, direction) in [
            (command::PLAYBACK_STREAM_KILLED, Direction::Output),
            (command::RECORD_STREAM_KILLED, Direction::Input),
        ] {
            let mut ended = Written::default();
            ended.number(killed);
            ended.number(INVALID);
            ended.number(2);
            assert_eq!(
                read(&ended.0),
                Ok(Packet::Killed {
                    direction,
                    channel: 2
                })
            );
        }
        assert_eq!(read(&[tag::U32, 0]), Err(Error::Short(1)));
        assert_eq!(read(&[tag::U8, 0]), Err(Error::Type(0, tag::U8, tag::U32)));
    }

    #[test]
    fn the_version_is_the_lower_of_the_two_without_its_flags() {
        let mut values = Written::default();
        values.number(0x8000_0000 | 0x28);
        assert_eq!(version(&values.0), Ok(VERSION));
        let mut values = Written::default();
        values.number(OLDEST);
        assert_eq!(version(&values.0), Ok(OLDEST));
        let mut values = Written::default();
        values.number(32);
        assert_eq!(version(&values.0), Err(Error::Version(32)));
        assert_eq!(acknowledged(&[]), Ok(()));
        assert_eq!(acknowledged(&[tag::TRUE]), Err(Error::Trailing(1)));
    }

    #[test]
    fn the_server_s_defaults_are_read() {
        let mut values = Written::default();
        values.string("PulseAudio (on PipeWire 1.4.2)");
        values.string("15.0.0");
        values.string("person");
        values.string("laptop");
        values
            .0
            .extend_from_slice(&[tag::SAMPLE_SPEC, 3, 2, 0, 0, 0xbb, 0x80]);
        values.string("speakers");
        values.none();
        values.number(0x1234);
        values.0.extend_from_slice(&[tag::CHANNEL_MAP, 2, 1, 2]);
        assert_eq!(
            defaults(&values.0),
            Ok(Defaults {
                output: Some(String::from("speakers")),
                input: None
            })
        );
        values.0.push(tag::TRUE);
        assert!(defaults(&values.0).is_err());
    }

    #[test]
    fn a_list_of_devices_is_read_whole() {
        let mut values = written_device("monitor", &[NORM / 2, NORM], true, 9);
        values.extend(written_device("microphone", &[NORM], false, INVALID));
        let read = devices(&values, Direction::Input)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            read,
            [
                Device {
                    name: String::from("monitor"),
                    description: String::from("monitor described"),
                    volumes: vec![NORM / 2, NORM],
                    positions: vec![Position::FRONT_LEFT, Position::FRONT_RIGHT],
                    muted: true,
                    monitor: true,
                    card: Some(3),
                    ports: vec![Port {
                        name: String::from("analog-output-speaker"),
                        description: String::from("Speakers"),
                        available: Availability::Yes,
                    }],
                    port: Some(String::from("analog-output-speaker")),
                    form_factor: Some(String::from("internal")),
                },
                Device {
                    name: String::from("microphone"),
                    description: String::from("microphone described"),
                    volumes: vec![NORM],
                    positions: vec![Position::FRONT_LEFT, Position::FRONT_RIGHT],
                    muted: false,
                    monitor: false,
                    card: Some(3),
                    ports: vec![Port {
                        name: String::from("analog-output-speaker"),
                        description: String::from("Speakers"),
                        available: Availability::Yes,
                    }],
                    port: Some(String::from("analog-output-speaker")),
                    form_factor: Some(String::from("internal")),
                },
            ]
        );
        // A sink's monitor field names its own monitor: a sink is never
        // one.
        let sinks = devices(
            &written_device("speakers", &[NORM], false, 9),
            Direction::Output,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!sinks[0].monitor);
        // A device of no card says none.
        let mut cardless = written_device("virtual", &[NORM], false, INVALID);
        let at = cardless
            .windows(5)
            .position(|window| window == [tag::U32, 0, 0, 0, 3])
            .unwrap_or_else(|| panic!("no card"));
        cardless[at + 1..at + 5].copy_from_slice(&INVALID.to_be_bytes());
        let read = devices(&cardless, Direction::Output)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read[0].card, None);
        assert_eq!(
            [0, 1, 2, 9].map(Availability::of),
            [
                Availability::Unknown,
                Availability::No,
                Availability::Yes,
                Availability::Unknown
            ]
        );
        assert_eq!(devices(&[], Direction::Output), Ok(Vec::new()));
        // A list cut anywhere is refused, never read in part.
        let first = written_device("monitor", &[1, 2], true, 9).len();
        for end in 1..values.len() {
            if devices(&values[..end], Direction::Input).is_ok() {
                // Only the end of the first device reads.
                assert_eq!(end, first);
            }
        }
    }

    #[test]
    fn strings_are_ended_utf_8() {
        let mut values = Written::default();
        values.number(command::REPLY);
        values.number(1);
        let mut unended = values.0.clone();
        unended.extend_from_slice(&[tag::STRING, b'a']);
        let mut read_values = super::Read::new(&unended[10..]);
        assert_eq!(read_values.string(), Err(Error::String(0)));
        let invalid = [tag::STRING, 0xff, 0];
        assert_eq!(super::Read::new(&invalid).string(), Err(Error::String(0)));
        let mut truth = super::Read::new(&[tag::U8]);
        assert_eq!(truth.truth(), Err(Error::Type(0, tag::U8, tag::TRUE)));
    }

    #[test]
    fn properties_keep_strings_and_pass_over_other_values() {
        let mut values = Written::default();
        values.0.push(tag::PROPLIST);
        values.string("text");
        values.number(3);
        values.bytes(b"ab\0");
        values.string("binary");
        values.number(2);
        values.bytes(&[0xff, 1]);
        values.none();
        let mut reading = super::Read::new(&values.0);
        let properties = reading
            .properties()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(properties.len(), 1);
        assert_eq!(properties.get("text").map(String::as_str), Some("ab"));
        // A value whose length is not the one announced.
        let mut wrong = Written::default();
        wrong.0.push(tag::PROPLIST);
        wrong.string("text");
        wrong.number(4);
        wrong.bytes(b"ab\0");
        assert_eq!(
            super::Read::new(&wrong.0).properties(),
            Err(Error::Length(13))
        );
    }

    #[test]
    fn a_volume_is_a_percent_of_the_norm_and_scales_in_proportion() {
        assert_eq!(percent(&[]), 0);
        assert_eq!(percent(&[NORM / 2, NORM / 4]), 50);
        assert_eq!(percent(&[NORM * 2]), 100);
        assert_eq!(scaled(&[NORM, NORM / 2], 50), [NORM / 2, NORM / 4]);
        assert_eq!(scaled(&[0, 0], 30), [19_660, 19_660]);
        assert_eq!(scaled(&[NORM], 200), [NORM]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn no_payload_panics(payload in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = read(&payload);
            let _ = devices(&payload, Direction::Input);
            let _ = defaults(&payload);
            let _ = version(&payload);
            let _ = crate::streams::streams(&payload, true);
            let _ = crate::streams::streams(&payload, false);
            let _ = crate::cards::cards(&payload);
            let _ = crate::streams::opened(&payload, true);
            let _ = crate::streams::opened(&payload, false);
        }

        #[test]
        fn a_scaled_volume_reads_as_its_percent(
            volumes in proptest::collection::vec(0..NORM * 2, 1..8),
            level in 0_u8..=100,
        ) {
            prop_assert_eq!(percent(&scaled(&volumes, level)), level);
        }
    }
}
