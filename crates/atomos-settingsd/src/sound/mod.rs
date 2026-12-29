// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/status/volume.js`; ported to Rust, the slider's and the icon's
//! requests made by the settings daemon for the shell rather than by the shell itself.
//!
//! Sound (roadmap M22.19's sound, M22.12's volume; decision 0241): the
//! session's one client of PipeWire's `PulseAudio` server for the desktop's
//! parts that are no app -- the quick settings' sliders, and the volume keys
//! once they are ported (02-mediakeys) -- served on the session bus as
//! `de.ts13.atomos.SettingsDaemon.Sound` ([`object`]). The shell links no
//! sound library and holds no socket of the sound server's: it reads and
//! writes the volume here, as it reads and writes the brightness
//! (decision 0215's shape: one reader of an owner's state in the session,
//! the shell over the session bus).
//!
//! The sound server is the owner of every value (decision 0217): what is
//! published is what it said last, read whole after each of its events
//! ([`session`]); a change asked is sent to it and shown at once, the next
//! reading taking its word over.
//!
//! - [`Snapshot`]: what the server said, whole.
//! - [`Published`]: what the object shows of it.
//! - [`Change`] and [`requests`]: what a person asks, and what is sent for it
//!   -- gnome-shell's slider and icon (`js/ui/status/volume.js`).
//! - [`session`]: the protocol, without a socket.
//! - [`connection`]: the socket, in the daemon's one wait.
//! - [`object`]: the object on the session bus.

pub mod connection;
pub mod object;
pub mod session;

use atomos_pulseaudio::streams::Stream;
use atomos_pulseaudio::{self as pulse, Defaults, Device, Direction, Request};

/// The level a silent device is raised to as it is unmuted by its icon:
/// gnome-shell's `UNMUTE_DEFAULT_VOLUME`, a quarter of the norm.
pub const RAISED: u8 = 25;

/// What the server said last, whole.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    /// Its default devices.
    pub defaults: Defaults,
    /// Its sinks.
    pub outputs: Vec<Device>,
    /// Its sources, the monitors among them.
    pub inputs: Vec<Device>,
    /// What records from a source.
    pub recordings: Vec<Stream>,
}

impl Snapshot {
    /// The devices of `direction` a person may choose: every sink, and every
    /// source but a sink's monitor, which upstream does not offer as an
    /// input -- each with a channel at least, as a device without one has
    /// no volume to set.
    pub fn devices(&self, direction: Direction) -> impl Iterator<Item = &Device> {
        let listed = match direction {
            Direction::Output => &self.outputs,
            Direction::Input => &self.inputs,
        };
        listed
            .iter()
            .filter(|device| !device.monitor && !device.volumes.is_empty())
    }

    /// The default device of `direction`, where the server names one it
    /// lists.
    #[must_use]
    pub fn chosen(&self, direction: Direction) -> Option<&Device> {
        let name = match direction {
            Direction::Output => self.defaults.output.as_deref(),
            Direction::Input => self.defaults.input.as_deref(),
        }?;
        self.devices(direction).find(|device| device.name == name)
    }

    /// The device of `direction` named `name`, monitors among them.
    fn named(&mut self, direction: Direction, name: &str) -> Option<&mut Device> {
        let listed = match direction {
            Direction::Output => &mut self.outputs,
            Direction::Input => &mut self.inputs,
        };
        listed.iter_mut().find(|device| device.name == name)
    }

    /// Whether anything records: any recording at all, the Settings'
    /// level meter among them, which keeps the microphone open while it
    /// runs. gnome-shell's `_maybeShowInput` passes over the volume
    /// controls by the `application.id` each gives itself, which any
    /// program may take to record unseen; here none is passed over.
    #[must_use]
    pub fn recording(&self) -> bool {
        !self.recordings.is_empty()
    }

    /// `request` taken as the server will take it: what the next reading
    /// would say, shown before it comes. A request for a device the server
    /// does not list changes nothing.
    pub fn apply(&mut self, request: &Request) {
        match request {
            Request::Volume(direction, name, volumes) => {
                if let Some(device) = self.named(*direction, name) {
                    device.volumes.clone_from(volumes);
                }
            }
            Request::Mute(direction, name, muted) => {
                if let Some(device) = self.named(*direction, name) {
                    device.muted = *muted;
                }
            }
            Request::Default(Direction::Output, name) => {
                self.defaults.output = Some(name.clone());
            }
            Request::Default(Direction::Input, name) => {
                self.defaults.input = Some(name.clone());
            }
            Request::Authenticate
            | Request::Name(_)
            | Request::Subscribe(_)
            | Request::Server
            | Request::Devices(_)
            | Request::Recordings
            | Request::Playbacks
            | Request::Cards
            | Request::Port(..)
            | Request::Profile(..)
            | Request::StreamVolume(..)
            | Request::StreamMute(..)
            | Request::Peaks { .. }
            | Request::Playback { .. }
            | Request::Drain(_)
            | Request::Close(..) => {}
        }
    }
}

/// Whether `device` is headphones: built as headphones or a headset, or its
/// active port's name says headphones -- gnome-shell's `_findHeadphones`,
/// whose port test is a name's part, as ALSA's and `PulseAudio`'s names of
/// headphones are many.
#[must_use]
pub fn headphones(device: &Device) -> bool {
    matches!(device.form_factor.as_deref(), Some("headset" | "headphone"))
        || device
            .port
            .as_deref()
            .is_some_and(|port| port.contains("headphone"))
}

/// What the object shows of a direction: its default device.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Side {
    /// The default device's level in percent ([`pulse::percent`]); none
    /// where there is no default device, or no server.
    pub volume: Option<u8>,
    /// Whether the default device is muted.
    pub muted: bool,
    /// The default device's name; empty where there is none.
    pub device: String,
    /// The devices to choose from, each its name and its description, in the
    /// server's order.
    pub devices: Vec<(String, String)>,
}

impl Side {
    /// The side of `direction` of what the server said.
    fn of(snapshot: &Snapshot, direction: Direction) -> Self {
        let chosen = snapshot.chosen(direction);
        Self {
            volume: chosen.map(|device| pulse::percent(&device.volumes)),
            muted: chosen.is_some_and(|device| device.muted),
            device: chosen.map_or_else(String::new, |device| device.name.clone()),
            devices: snapshot
                .devices(direction)
                .map(|device| (device.name.clone(), device.description.clone()))
                .collect(),
        }
    }
}

/// What the object publishes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Published {
    /// The output.
    pub output: Side,
    /// The input.
    pub input: Side,
    /// Whether the default output is headphones ([`headphones`]).
    pub headphones: bool,
    /// Whether an application records ([`Snapshot::recording`]).
    pub recording: bool,
}

impl Published {
    /// What is published of `snapshot`: nothing known where there is none
    /// -- no server reached, or none read yet.
    #[must_use]
    pub fn of(snapshot: Option<&Snapshot>) -> Self {
        snapshot.map_or_else(Self::default, |snapshot| Self {
            output: Side::of(snapshot, Direction::Output),
            input: Side::of(snapshot, Direction::Input),
            headphones: snapshot.chosen(Direction::Output).is_some_and(headphones),
            recording: snapshot.recording(),
        })
    }
}

/// What a person asks of the sound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The default device of the direction set to a level, in percent.
    Volume(Direction, u8),
    /// The default device of the direction muted, or not.
    Muted(Direction, bool),
    /// The device named chosen as the direction's default.
    Device(Direction, String),
}

/// Why a change cannot be asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// No sound server is reached, or it has said nothing yet.
    #[error("no sound server is reached")]
    NoServer,
    /// The direction has no default device.
    #[error("there is no default device to change")]
    NoDevice,
    /// The device named is none the server lists for the direction.
    #[error("the sound server lists no device {0:?} to choose")]
    Unknown(String),
}

/// The requests that make `change` of what the server said, `snapshot`:
///
/// - a level of nought mutes the device, its channels at nought; any other
///   unmutes a muted one after its channels are set, their balance kept
///   ([`pulse::scaled`]) -- gnome-shell's `_sliderChanged`, which sets a
///   volume under one unit as nought, muted;
/// - unmuting a silent device raises it to [`RAISED`] first -- its
///   `icon-clicked`;
/// - a device chosen is the server's default, which WirePlumber keeps.
///
/// Nothing is asked where the device already is as asked.
///
/// # Errors
///
/// [`Refusal`] where there is no default device, or no device of the name.
pub fn requests(snapshot: &Snapshot, change: &Change) -> Result<Vec<Request>, Refusal> {
    let (direction, level_asked, muted) = match change {
        Change::Device(direction, name) => {
            if snapshot
                .devices(*direction)
                .all(|device| device.name != *name)
            {
                return Err(Refusal::Unknown(name.clone()));
            }
            return Ok(vec![Request::Default(*direction, name.clone())]);
        }
        Change::Volume(direction, percent) => (*direction, Some(*percent), *percent == 0),
        Change::Muted(direction, muted) => (*direction, None, *muted),
    };
    let device = snapshot.chosen(direction).ok_or(Refusal::NoDevice)?;
    // The level asked, or, where a silent device is unmuted, the quarter.
    let silent = pulse::percent(&device.volumes) == 0;
    let wanted = level_asked.or_else(|| (!muted && silent).then_some(RAISED));
    let mut asked = Vec::new();
    // Judged on the channels, not the percent shown: a device at 99.6
    // percent asked 100 is set to the norm exactly.
    if let Some(volumes) = wanted
        .map(|percent| pulse::scaled(&device.volumes, percent))
        .filter(|volumes| *volumes != device.volumes)
    {
        asked.push(Request::Volume(direction, device.name.clone(), volumes));
    }
    if device.muted != muted {
        asked.push(Request::Mute(direction, device.name.clone(), muted));
    }
    Ok(asked)
}
