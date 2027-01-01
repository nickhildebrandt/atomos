// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/status/volume.js`; ported to Rust, the slider's and the icon's
//! requests made by the settings daemon for the shell rather than by the shell itself.
//!
//! Sound (roadmap M22.19's sound, M22.12's volume; decision 0241, amended
//! 2026-12-29): the session's one client of PipeWire for the desktop's
//! parts that are no app -- the quick settings' sliders, and the volume keys
//! once they are ported (02-mediakeys) -- served on the session bus as
//! `de.ts13.atomos.SettingsDaemon.Sound` ([`object`]). The shell links no
//! sound library and holds no socket of the sound server's: it reads and
//! writes the volume here, as it reads and writes the brightness
//! (decision 0215's shape: one reader of an owner's state in the session,
//! the shell over the session bus).
//!
//! The sound server -- PipeWire, and WirePlumber, its session manager,
//! which keeps the defaults and the person's volumes -- is the owner of
//! every value (decision 0217): what is published is what it said last,
//! read whole ([`atomos_pipewire::sound`], the one model of it, which the
//! Settings read too from 03-pipewirestream on); a change asked is written to it and shown at once, the next
//! reading taking its word over ([`session`]).
//!
//! - [`Snapshot`]: what the server said, whole.
//! - [`Published`]: what the object shows of it.
//! - [`Change`] and [`requests`]: what a person asks, and what is written
//!   for it -- gnome-shell's slider and icon (`js/ui/status/volume.js`).
//! - [`session`]: the changes held over the readings, without a socket.
//! - [`connection`]: PipeWire's socket, in the daemon's one wait.
//! - [`object`]: the object on the session bus.

pub mod connection;
pub mod object;
pub mod session;

use atomos_pipewire::sound::channels::{percent, scaled};
use atomos_pipewire::sound::{Change as Write, Device, Direction, Sound as Snapshot};

/// The level a silent device is raised to as it is unmuted by its icon:
/// gnome-shell's `UNMUTE_DEFAULT_VOLUME`, a quarter of the norm.
pub const RAISED: u8 = 25;

/// The devices of `direction` of `snapshot` a person may choose: each
/// with a channel at least, as a device without one has no volume to
/// set.
pub fn devices(snapshot: &Snapshot, direction: Direction) -> impl Iterator<Item = &Device> {
    snapshot
        .devices(direction)
        .iter()
        .filter(|device| !device.volumes.is_empty())
}

/// The default device of `direction`, where the session names one it
/// lists that a person may choose.
#[must_use]
pub fn chosen(snapshot: &Snapshot, direction: Direction) -> Option<&Device> {
    snapshot
        .chosen(direction)
        .filter(|device| !device.volumes.is_empty())
}

/// Whether anything records: any recording at all, the Settings' level
/// meter among them, which keeps the microphone open while it runs.
/// gnome-shell's `_maybeShowInput` passes over the volume controls by the
/// `application.id` each gives itself, which any program may take to
/// record unseen; here none is passed over.
#[must_use]
pub fn recording(snapshot: &Snapshot) -> bool {
    !snapshot.recordings.is_empty()
}

/// `write` taken as the server will take it: what the next reading would
/// say, shown before it comes. A write for a device the server does not
/// list changes nothing.
pub fn apply(snapshot: &mut Snapshot, write: &Write) {
    match write {
        Write::Volume(direction, name, volumes) => {
            if let Some(device) = device_mut(snapshot, *direction, name) {
                device.volumes.clone_from(volumes);
            }
        }
        Write::Mute(direction, name, muted) => {
            if let Some(device) = device_mut(snapshot, *direction, name) {
                device.muted = *muted;
            }
        }
        Write::Default(Direction::Output, name) => {
            snapshot.defaults.output = Some(name.clone());
        }
        Write::Default(Direction::Input, name) => {
            snapshot.defaults.input = Some(name.clone());
        }
        Write::Port(..) | Write::Profile(..) | Write::StreamVolume(..) | Write::StreamMute(..) => {}
    }
}

/// The device of `direction` named `name`, to change.
fn device_mut<'a>(
    snapshot: &'a mut Snapshot,
    direction: Direction,
    name: &str,
) -> Option<&'a mut Device> {
    match direction {
        Direction::Output => &mut snapshot.outputs,
        Direction::Input => &mut snapshot.inputs,
    }
    .iter_mut()
    .find(|device| device.name == name)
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
    /// The default device's level in percent ([`percent`]); none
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
        let chosen = chosen(snapshot, direction);
        Self {
            volume: chosen.map(|device| percent(&device.volumes)),
            muted: chosen.is_some_and(|device| device.muted),
            device: chosen.map_or_else(String::new, |device| device.name.clone()),
            devices: devices(snapshot, direction)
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
    /// Whether an application records ([`recording`]).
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
            headphones: chosen(snapshot, Direction::Output).is_some_and(headphones),
            recording: recording(snapshot),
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
///   ([`scaled`]) -- gnome-shell's `_sliderChanged`, which sets a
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
pub fn requests(snapshot: &Snapshot, change: &Change) -> Result<Vec<Write>, Refusal> {
    let (direction, level_asked, muted) = match change {
        Change::Device(direction, name) => {
            if devices(snapshot, *direction).all(|device| device.name != *name) {
                return Err(Refusal::Unknown(name.clone()));
            }
            return Ok(vec![Write::Default(*direction, name.clone())]);
        }
        Change::Volume(direction, percent) => (*direction, Some(*percent), *percent == 0),
        Change::Muted(direction, muted) => (*direction, None, *muted),
    };
    let device = chosen(snapshot, direction).ok_or(Refusal::NoDevice)?;
    // The level asked, or, where a silent device is unmuted, the quarter.
    let silent = percent(&device.volumes) == 0;
    let wanted = level_asked.or_else(|| (!muted && silent).then_some(RAISED));
    let mut asked = Vec::new();
    // Judged on the channels, not the percent shown: a device at 99.6
    // percent asked 100 is set to the norm exactly.
    if let Some(volumes) = wanted
        .map(|level| scaled(&device.volumes, level))
        .filter(|volumes| *volumes != device.volumes)
    {
        asked.push(Write::Volume(direction, device.name.clone(), volumes));
    }
    if device.muted != muted {
        asked.push(Write::Mute(direction, device.name.clone(), muted));
    }
    Ok(asked)
}
