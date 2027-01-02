// SPDX-License-Identifier: GPL-3.0-or-later

//! Sound (roadmap M22.19's sound, M22.12's volume; decision 0241, amended
//! 2026-12-29): the session's one client of PipeWire for the desktop's
//! parts that are no app -- the quick settings' sliders, and the volume keys
//! once they are ported (02-mediakeys) -- served on the session bus as
//! `de.ts13.atomos.SettingsDaemon.Sound` (`atomos_settingsd_interface::sound`,
//! served by [`crate::program`]). The shell links no sound library and holds
//! no socket of the sound server's: it reads and writes the volume there, as
//! it reads and writes the brightness (decision 0215's shape: one reader of
//! an owner's state in the session, the shell over the session bus).
//!
//! The sound server -- PipeWire, and WirePlumber, its session manager,
//! which keeps the defaults and the person's volumes -- is the owner of
//! every value (decision 0217): what is published is what it said last,
//! read whole ([`atomos_pipewire::sound`], the one model of it, which the
//! Settings read too from 03-pipewirestream on); a change asked is written to it and shown at once, the next
//! reading taking its word over ([`session`]).
//!
//! What the object publishes of each direction is its default device's:
//! its level in percent of the norm, 0 to 100 -- the scale gnome-shell's
//! slider moves on, on PipeWire's cube as pipewire-pulse writes it --, its
//! muting, its name, and the devices to choose from; whether the default
//! output is [`headphones`], and whether anything records ([`recording`]).
//! A write is answered once it is written, its effect published before the
//! answer and the server's own word after it. None of it is privileged
//! (rulebook R22.35): it does what the person's own client of their own
//! sound server may do, and the session bus is the person's alone.
//!
//! - [`Snapshot`]: what the server said, whole.
//! - [`published`]: what the object shows of it.
//! - [`requests`]: what is written for a change a person asks
//!   (`atomos_settingsd_interface::sound::Change`) -- gnome-shell's slider
//!   and icon (`js/ui/status/volume.js`).
//! - [`session`]: the changes held over the readings, without a socket.
//! - [`connection`]: PipeWire's socket, in the daemon's one wait.

pub mod connection;
pub mod session;

use atomos_dbus::served::Failure;
use atomos_pipewire::sound::channels::{percent, scaled};
use atomos_pipewire::sound::{Change as Write, Device, Direction, Sound as Snapshot};
use atomos_settingsd_interface::sound::{
    self as interface, Change, NO_DEVICE, NO_SOUND_SERVER, Side, Sound, UNKNOWN_DEVICE,
};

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

/// What the object publishes of `snapshot`: nothing known where there is
/// none -- no server reached, or none read yet.
#[must_use]
pub fn published(snapshot: Option<&Snapshot>) -> Sound {
    snapshot.map_or_else(Sound::default, |snapshot| Sound {
        output: side(snapshot, Direction::Output),
        input: side(snapshot, Direction::Input),
        headphones: chosen(snapshot, Direction::Output).is_some_and(headphones),
        recording: recording(snapshot),
    })
}

/// What the object shows of `direction` of what the server said: its
/// default device's level in percent ([`percent`]), its muting and its
/// name, and the devices to choose from, each its name and its
/// description, in the server's order.
fn side(snapshot: &Snapshot, direction: Direction) -> Side {
    let chosen = chosen(snapshot, direction);
    Side {
        volume: chosen.map(|device| percent(&device.volumes)),
        muted: chosen.is_some_and(|device| device.muted),
        device: chosen.map_or_else(String::new, |device| device.name.clone()),
        devices: devices(snapshot, direction)
            .map(|device| (device.name.clone(), device.description.clone()))
            .collect(),
    }
}

/// The sound server's direction of the interface's `direction`: where a
/// change asked of the object becomes what is written to the server.
const fn server_s(direction: interface::Direction) -> Direction {
    match direction {
        interface::Direction::Output => Direction::Output,
        interface::Direction::Input => Direction::Input,
    }
}

/// Why a change cannot be asked. Its text quotes nothing the caller
/// wrote: it is the answer the caller is refused with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// No sound server is reached, or it has said nothing yet.
    #[error("no sound server is reached")]
    NoServer,
    /// The direction has no default device.
    #[error("there is no default device to change")]
    NoDevice,
    /// The device named is none the server lists for the direction.
    #[error("the sound server lists no device of that name to choose")]
    Unknown,
}

impl Refusal {
    /// The failure a write of the object is answered with: the interface's
    /// error of the refusal, saying it.
    #[must_use]
    pub fn failure(self) -> Failure {
        let name = match self {
            Self::NoServer => NO_SOUND_SERVER,
            Self::NoDevice => NO_DEVICE,
            Self::Unknown => UNKNOWN_DEVICE,
        };
        Failure::new(name, self.to_string())
    }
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
            let direction = server_s(*direction);
            if devices(snapshot, direction).all(|device| device.name != *name) {
                return Err(Refusal::Unknown);
            }
            return Ok(vec![Write::Default(direction, name.clone())]);
        }
        Change::Volume(direction, percent) => (server_s(*direction), Some(*percent), *percent == 0),
        Change::Muted(direction, muted) => (server_s(*direction), None, *muted),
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
