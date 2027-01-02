// SPDX-License-Identifier: GPL-3.0-or-later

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
//! - [`choices`]: the entries a person chooses among, each device or each
//!   of its ports, named as the Settings name them.
//! - [`Published`]: what the object shows of it.
//! - [`Change`] and [`requests`]: what a person asks, and what is written
//!   for it -- gnome-shell's slider and icon (`js/ui/status/volume.js`).
//! - [`session`]: the changes held over the readings, without a socket.
//! - [`connection`]: PipeWire's socket, in the daemon's one wait.
//! - [`object`]: the object on the session bus.

pub mod connection;
pub mod object;
pub mod session;

use atomos_device_presentation::sound::{self as presentation, Entry, Press};
use atomos_pipewire::param::Availability;
use atomos_pipewire::sound::channels::{percent, scaled};
use atomos_pipewire::sound::{Change as Write, Device, Direction, Port, Sound as Snapshot};

/// What separates a device's name from its port's in an entry's key, as
/// the Settings' entries separate them (`atomos_pulseaudio::choices`). An
/// entry is found by its whole key among the entries listed, never by
/// splitting one, so a name that held it would only fail to match.
const SEPARATOR: char = '\u{1f}';

/// The form factor of a card that is the machine's own.
const BUILT_IN: &str = "internal";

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

/// An entry of a direction's choice of device: a device, or one of its
/// ports where it has two or more a person can use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice<'a> {
    /// What the entry is named by: the device's name, or with its port's
    /// after a unit separator.
    pub key: String,
    /// What a person is shown ([`presentation::names`]).
    pub label: String,
    /// The device.
    pub device: &'a Device,
    /// The port, where the entry is one.
    pub port: Option<&'a Port>,
}

/// The entries of `direction` of `snapshot` a person may choose -- the
/// devices of [`devices`] --, each device or each of its ports a person
/// can use -- one not unplugged, or the one in use, which a device keeps
/// for a moment after it is unplugged -- where it has two or more, as
/// GNOME's `GvcMixerUIDevice` lists a card's ports; each named among the
/// others by its port -- the entry's own, or the device's active one --
/// and its card, as the desktop names a sound device
/// ([`atomos_device_presentation::sound`]). The Settings' Sound page lists
/// by the same rule over the `PulseAudio` protocol
/// (`atomos_pulseaudio::choices`), so that one device is one entry with one
/// name in both.
#[must_use]
pub fn choices(snapshot: &Snapshot, direction: Direction) -> Vec<Choice<'_>> {
    let mut listed: Vec<(&Device, Option<&Port>)> = Vec::new();
    for device in devices(snapshot, direction) {
        let usable: Vec<&Port> = device
            .ports
            .iter()
            .filter(|port| {
                port.available != Availability::No || device.port.as_ref() == Some(&port.name)
            })
            .collect();
        if usable.len() < 2 {
            listed.push((device, None));
        } else {
            listed.extend(usable.into_iter().map(|port| (device, Some(port))));
        }
    }
    let keys: Vec<String> = listed
        .iter()
        .map(|&(device, port)| {
            port.map_or_else(
                || device.name.clone(),
                |port| format!("{}{SEPARATOR}{}", device.name, port.name),
            )
        })
        .collect();
    // What tells twins apart for good: the place their card is plugged
    // into first, then the key (`Entry::identity`).
    let identities: Vec<String> = listed
        .iter()
        .zip(&keys)
        .map(|(&(device, _), key)| {
            snapshot
                .card(device)
                .and_then(|card| card.bus_path.as_deref())
                .map_or_else(|| key.clone(), |place| format!("{place}{SEPARATOR}{key}"))
        })
        .collect();
    let entries: Vec<Entry<'_>> = listed
        .iter()
        .zip(&identities)
        .map(|(&(device, port), identity)| Entry {
            identity,
            device: &device.description,
            port: port
                .or_else(|| active_port(device))
                .map(|port| port.description.as_str()),
            card: snapshot.card(device).map(|card| presentation::Card {
                description: &card.description,
                built_in: card.form_factor.as_deref() == Some(BUILT_IN),
            }),
        })
        .collect();
    let labels = presentation::names(&entries);
    listed
        .into_iter()
        .zip(keys.into_iter().zip(labels))
        .map(|((device, port), (key, label))| Choice {
            key,
            label,
            device,
            port,
        })
        .collect()
}

/// The port `device` sounds or listens through.
fn active_port(device: &Device) -> Option<&Port> {
    let name = device.port.as_ref()?;
    device.ports.iter().find(|port| &port.name == name)
}

/// The entry of `choices` that stands for `device` as it is: its active
/// port's, or the device's first.
#[must_use]
pub fn active<'a, 'b>(choices: &'b [Choice<'a>], device: &Device) -> Option<&'b Choice<'a>> {
    let of_device = || {
        choices
            .iter()
            .filter(|choice| choice.device.name == device.name)
    };
    of_device()
        .find(|choice| {
            choice
                .port
                .is_some_and(|port| Some(&port.name) == device.port.as_ref())
        })
        .or_else(|| of_device().next())
}

/// The writes choosing the entry named `key` of `choices`, of
/// `direction`, asks where the server's default is `default`: its port,
/// where the entry is a port the device has not chosen, then the device as
/// the default, where it is not -- GNOME's
/// `gvc_mixer_control_change_output`; nothing for an entry not listed.
#[must_use]
pub fn choosing(
    choices: &[Choice<'_>],
    direction: Direction,
    default: Option<&str>,
    key: &str,
) -> Vec<Write> {
    let Some(choice) = choices.iter().find(|choice| choice.key == key) else {
        return Vec::new();
    };
    let mut asked = Vec::new();
    if let Some(port) = choice.port
        && choice.device.port.as_ref() != Some(&port.name)
    {
        asked.push(Write::Port(
            direction,
            choice.device.name.clone(),
            port.name.clone(),
        ));
    }
    if default != Some(choice.device.name.as_str()) {
        asked.push(Write::Default(direction, choice.device.name.clone()));
    }
    asked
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
        Write::Port(direction, name, port) => {
            if let Some(device) = device_mut(snapshot, *direction, name) {
                device.port = Some(port.clone());
            }
        }
        Write::Default(Direction::Output, name) => {
            snapshot.defaults.output = Some(name.clone());
        }
        Write::Default(Direction::Input, name) => {
            snapshot.defaults.input = Some(name.clone());
        }
        Write::Profile(..) | Write::StreamVolume(..) | Write::StreamMute(..) => {}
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

/// What the object shows of a direction: its default device.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Side {
    /// The default device's level in percent ([`percent`]); none
    /// where there is no default device, or no server.
    pub volume: Option<u8>,
    /// Whether the default device is muted.
    pub muted: bool,
    /// The default device's entry by its key: its active port's where its
    /// ports are entries; empty where there is none.
    pub device: String,
    /// The entries to choose from, each its key and its name
    /// ([`choices`]), in the server's order.
    pub devices: Vec<(String, String)>,
}

impl Side {
    /// The side of `direction` of what the server said.
    fn of(snapshot: &Snapshot, direction: Direction) -> Self {
        let default = chosen(snapshot, direction);
        let entries = choices(snapshot, direction);
        Self {
            volume: default.map(|device| percent(&device.volumes)),
            muted: default.is_some_and(|device| device.muted),
            device: default
                .and_then(|device| active(&entries, device))
                .map_or_else(String::new, |entry| entry.key.clone()),
            devices: entries
                .iter()
                .map(|entry| (entry.key.clone(), entry.label.clone()))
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
    /// The entry of the key chosen: its device as the direction's default,
    /// on its port where the entry is one.
    Device(Direction, String),
}

atomos_error::error! {
    /// Why a change cannot be asked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// No sound server is reached, or it has said nothing yet.
        #[error("no sound server is reached")]
        NoServer,
        /// The direction has no default device.
        #[error("there is no default device to change")]
        NoDevice,
        /// The entry named is none the server lists for the direction.
        #[error("the sound server lists no device {0:?} to choose")]
        Unknown(String),
    }
}

/// The requests that make `change` of what the server said, `snapshot`:
///
/// - a level of nought mutes the device, its channels at nought; any other
///   unmutes a muted one after its channels are set, their balance kept
///   ([`scaled`]) -- gnome-shell's `_sliderChanged`, which sets a
///   volume under one unit as nought, muted;
/// - unmuting a silent device raises it to a quarter first, the desktop's
///   one act of a volume's button ([`Press::raised`]) -- its
///   `icon-clicked`;
/// - an entry chosen is its port, where it is one the device has not
///   chosen, and its device the server's default, which WirePlumber keeps
///   ([`choosing`], as Settings asks it).
///
/// Nothing is asked where the device already is as asked.
///
/// # Errors
///
/// [`Refusal`] where there is no default device, or no entry of the key.
pub fn requests(snapshot: &Snapshot, change: &Change) -> Result<Vec<Write>, Refusal> {
    let (direction, level_asked, muted) = match change {
        Change::Device(direction, key) => {
            let entries = choices(snapshot, *direction);
            if entries.iter().all(|entry| entry.key != *key) {
                return Err(Refusal::Unknown(key.clone()));
            }
            let default = match direction {
                Direction::Output => snapshot.defaults.output.as_deref(),
                Direction::Input => snapshot.defaults.input.as_deref(),
            };
            return Ok(choosing(&entries, *direction, default, key));
        }
        Change::Volume(direction, percent) => (*direction, Some(*percent), *percent == 0),
        Change::Muted(direction, muted) => (*direction, None, *muted),
    };
    let device = chosen(snapshot, direction).ok_or(Refusal::NoDevice)?;
    // The level asked, or, where a silent device is unmuted, the quarter.
    let wanted = level_asked.or_else(|| Press::to(muted).raised(percent(&device.volumes)));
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
