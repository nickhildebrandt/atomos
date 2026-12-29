// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `panels/sound/cc-sound-panel.c`,
//! `panels/sound/cc-sound-panel.blp`, `panels/sound/cc-device-combo-row.c`,
//! `panels/sound/cc-volume-slider.c`, `panels/sound/cc-profile-combo-row.c`,
//! `panels/sound/cc-balance-slider.c`, `panels/sound/cc-fade-slider.c`,
//! `panels/sound/cc-subwoofer-slider.c`, `panels/sound/cc-level-bar.c`,
//! `panels/sound/cc-output-test-wheel.c`, `panels/sound/cc-speaker-test-button.c`,
//! `panels/sound/cc-volume-levels-page.c`, `panels/sound/cc-stream-row.c`; ported to Rust,
//! made of what PipeWire's `PulseAudio` server says, with no volume above 100 percent and the
//! applications' volumes a group of the page.
//!
//! The Sound page: GNOME Settings' `panels/sound/cc-sound-panel.blp`, made
//! of what PipeWire's `PulseAudio` server says of the person's devices,
//! cards and streams ([`atomos_pulseaudio`], decision 0241).
//!
//! Each direction is upstream's group: the device chosen, from the
//! server's sinks or sources -- a source that only listens to a sink, a
//! monitor, left out, as upstream leaves it out -- each of its ports an
//! entry of its own where it has more than one a person can use, as
//! upstream's `GvcMixerUIDevice` lists a card's ports ([`choices`]); its
//! card's configuration, the profiles that hold the device's port, where
//! there are two or more ([`profiles`]); its volume, a button that mutes
//! and a scale to 100 percent; and for an output its balance, its fade
//! and its subwoofer, where its channels have them ([`leaned`]). Choosing
//! a device makes it the server's default, its port first where the entry
//! is a port, as upstream's `gvc_mixer_control_change_output` does. The
//! volume is upstream's `CcVolumeSlider` (`cc-volume-slider.c`): a muted
//! device's scale stands at nothing, the button's icon says the level, and
//! pressing it unmutes, raises a silent device to a quarter, or mutes
//! ([`icon`], [`pressed`]). Where a direction has no device, upstream's
//! group says so.
//!
//! Each group's title carries a meter of the device's level, fed live from
//! a stream of its peaks ([`meter`]), and the output's the button that
//! opens the speaker test ([`speakers`], [`test_sound`]). Below them, the
//! applications' volumes: each stream that plays or records, as upstream's
//! `CcVolumeLevelsPage` lists them ([`levels`]).
//!
//! Not here: a volume above 100 percent, whose switch the owner's ruling
//! D-20261224-0550 took away with GNOME's accessibility panel; the alert
//! sound's chooser, whose sound no program of the session plays yet.

use std::collections::BTreeSet;

use atomos_gettext::Message;
use atomos_pulseaudio::cards::Card;
use atomos_pulseaudio::channels::{self, Position};
use atomos_pulseaudio::streams::Stream;
use atomos_pulseaudio::{
    Availability, Defaults, Device, Direction, NORM, Port, Request, percent, scaled,
};
use atomos_syscall_process::random::Seeded;

use crate::text::Text;
use crate::view::{Entry, Group, Header, Kind, Row, View};

/// The page's actions, a group of its own that the page carries.
pub mod actions {
    /// The group's name.
    pub const GROUP: &str = "sound";
    /// Chooses the default output, by its entry's name ([`super::Choice`]).
    pub(crate) const OUTPUT: &str = "sound.output";
    /// Chooses the default input, by its entry's name.
    pub const INPUT: &str = "sound.input";
    /// Chooses the output's card's profile, by its name.
    pub const OUTPUT_PROFILE: &str = "sound.output-profile";
    /// Chooses the input's card's profile, by its name.
    pub const INPUT_PROFILE: &str = "sound.input-profile";
    /// Sets an output's volume: `(name, percent)`.
    pub const OUTPUT_VOLUME: &str = "sound.output-volume";
    /// Sets an input's volume: `(name, percent)`.
    pub const INPUT_VOLUME: &str = "sound.input-volume";
    /// Mutes an output, or not: `(name, muted)`.
    pub const OUTPUT_MUTE: &str = "sound.output-mute";
    /// Mutes an input, or not: `(name, muted)`.
    pub const INPUT_MUTE: &str = "sound.input-mute";
    /// Sets an output's balance: `(name, balance)`, `-1` to `1`.
    pub const BALANCE: &str = "sound.balance";
    /// Sets an output's fade: `(name, fade)`, `-1` to `1`.
    pub const FADE: &str = "sound.fade";
    /// Sets an output's subwoofer: `(name, level)`, nought to one.
    pub const SUBWOOFER: &str = "sound.subwoofer";
    /// Opens the speaker test of an output, by its name.
    pub const TEST: &str = "sound.test";
    /// Plays the test's sound on one speaker: `(name, position)`.
    pub const SPEAKER: &str = "sound.speaker";
    /// Sets the volume of what plays: `(index, percent)`.
    pub const PLAYBACK_VOLUME: &str = "sound.playback-volume";
    /// Mutes what plays, or not: `(index, muted)`.
    pub const PLAYBACK_MUTE: &str = "sound.playback-mute";
    /// Sets the volume of what records: `(index, percent)`.
    pub const RECORDING_VOLUME: &str = "sound.recording-volume";
    /// Mutes what records, or not: `(index, muted)`.
    pub const RECORDING_MUTE: &str = "sound.recording-mute";
}

/// The page's messages, upstream's -- and the speakers' names libpulse
/// gives them (`pa_channel_position_to_pretty_string`), which upstream's
/// speaker test shows.
pub mod messages {
    use atomos_gettext::Message;

    /// The output's group.
    pub const OUTPUT: Message = Message::new("Output");
    /// The output's device.
    pub(crate) const OUTPUT_DEVICE: Message = Message::new("_Output Device");
    /// The output's card's profile.
    pub const OUTPUT_PROFILE: Message = Message::new("_Configuration");
    /// The output's volume.
    pub const OUTPUT_VOLUME: Message = Message::new("O_utput Volume");
    /// The output's balance's row.
    pub const BALANCE_TITLE: Message = Message::new("_Balance");
    /// The output's fade's row.
    pub const FADE_TITLE: Message = Message::new("Fad_e");
    /// The output's subwoofer's row.
    pub const SUBWOOFER_TITLE: Message = Message::new("_Subwoofer");
    /// The balance's scale.
    pub const BALANCE: Message = Message::new("Balance");
    /// The fade's scale.
    pub const FADE: Message = Message::new("Fade");
    /// The subwoofer's scale, and the speaker of low frequencies.
    pub const SUBWOOFER: Message = Message::new("Subwoofer");
    /// The button that opens the speaker test: a command's label, which
    /// ends in no ellipsis where upstream's does (the desktop's rulebook,
    /// R23.6).
    pub const TEST: Message = Message::new("_Test");
    /// The speaker test's title.
    pub const TEST_SPEAKERS: Message = Message::new("Test Speakers");
    /// What the speaker test asks of the person.
    pub const SELECT_SPEAKER: Message = Message::new("Select a Speaker");
    /// No output's row.
    pub(crate) const OUTPUT_NONE_TITLE: Message = Message::new("Output Device");
    /// No output.
    pub(crate) const OUTPUT_NONE: Message = Message::new("No Output Devices");
    /// The input's group.
    pub(crate) const INPUT: Message = Message::new("Input");
    /// The input's device.
    pub(crate) const INPUT_DEVICE: Message = Message::new("_Input Device");
    /// The input's card's profile.
    pub const INPUT_PROFILE: Message = Message::new("Con_figuration");
    /// The input's volume.
    pub(crate) const INPUT_VOLUME: Message = Message::new("I_nput Volume");
    /// No input's row.
    pub(crate) const INPUT_NONE_TITLE: Message = Message::new("Input Device");
    /// No input.
    pub(crate) const INPUT_NONE: Message = Message::new("No Input Devices");
    /// The button that mutes: its tooltip and name.
    pub(crate) const MUTE: Message = Message::new("Mute");
    /// The button where the scale stands at nothing.
    pub(crate) const UNMUTE: Message = Message::new("Unmute");
    /// The scale's name.
    pub const VOLUME: Message = Message::new("Volume");
    /// The applications' volumes' group.
    pub const LEVELS: Message = Message::new("Volume Levels");
    /// No application plays or records.
    pub const NOTHING_PLAYS: Message = Message::new("No Sound Playing");
    /// A meter whose stream the server refused, could not be read of, or
    /// did not start within the page's bound: new in the port (decision
    /// 0241), where upstream's level bar stays empty unsaid.
    pub const METER_UNSTARTED: Message = Message::new("The level meter could not start");
    /// The speaker test's sound the server refused, could not be read of,
    /// or did not start within the page's bound: new in the port
    /// (decision 0241), where upstream's test stays silent unsaid.
    pub const TEST_UNSTARTED: Message = Message::new("The speaker test could not start");
    /// A speaker in front, on the left.
    pub const FRONT_LEFT: Message = Message::new("Front Left");
    /// A speaker in front, on the right.
    pub const FRONT_RIGHT: Message = Message::new("Front Right");
    /// A speaker in front, in the centre.
    pub const FRONT_CENTRE: Message = Message::new("Front Center");
    /// The one speaker of a mono device.
    pub const MONO: Message = Message::new("Mono");
    /// A speaker behind, in the centre.
    pub const REAR_CENTRE: Message = Message::new("Rear Center");
    /// A speaker behind, on the left.
    pub const REAR_LEFT: Message = Message::new("Rear Left");
    /// A speaker behind, on the right.
    pub const REAR_RIGHT: Message = Message::new("Rear Right");
    /// A speaker in front, left of the centre.
    pub const FRONT_LEFT_OF_CENTRE: Message = Message::new("Front Left-of-center");
    /// A speaker in front, right of the centre.
    pub const FRONT_RIGHT_OF_CENTRE: Message = Message::new("Front Right-of-center");
    /// A speaker at the side, on the left.
    pub const SIDE_LEFT: Message = Message::new("Side Left");
    /// A speaker at the side, on the right.
    pub const SIDE_RIGHT: Message = Message::new("Side Right");
}

/// What the server says of the person's sound.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Devices {
    /// The defaults.
    pub defaults: Defaults,
    /// The sinks.
    pub outputs: Vec<Device>,
    /// The sources, monitors among them.
    pub inputs: Vec<Device>,
    /// The cards.
    pub cards: Vec<Card>,
    /// What plays: each sink input.
    pub playbacks: Vec<Stream>,
    /// What records: each source output.
    pub recordings: Vec<Stream>,
    /// The page's own client, by the index the server gave it as it named
    /// itself (`atomos_pulseaudio::named`): the streams of that client --
    /// its meters and its speaker test -- are the page's own, known so
    /// from the server's first listing of them, never by a name a program
    /// gives itself, which any program may take.
    pub client: Option<u32>,
}

impl Devices {
    /// The devices of `direction` a person may choose: every sink, and every
    /// source but a monitor.
    fn listed(&self, direction: Direction) -> Vec<&Device> {
        match direction {
            Direction::Output => self.outputs.iter().collect(),
            Direction::Input => self
                .inputs
                .iter()
                .filter(|device| !device.monitor)
                .collect(),
        }
    }

    /// The device of `direction` the page shows: the server's default, or
    /// the first where the default is none of them.
    #[must_use]
    pub fn shown(&self, direction: Direction) -> Option<&Device> {
        let chosen = match direction {
            Direction::Output => self.defaults.output.as_deref(),
            Direction::Input => self.defaults.input.as_deref(),
        };
        let listed = self.listed(direction);
        listed
            .iter()
            .find(|device| Some(device.name.as_str()) == chosen)
            .or_else(|| listed.first())
            .copied()
    }

    /// The device of `direction` named `name`.
    fn named(&self, direction: Direction, name: &str) -> Option<&Device> {
        match direction {
            Direction::Output => &self.outputs,
            Direction::Input => &self.inputs,
        }
        .iter()
        .find(|device| device.name == name)
    }

    /// The card of `device`.
    fn card(&self, device: &Device) -> Option<&Card> {
        let index = device.card?;
        self.cards.iter().find(|card| card.index == index)
    }
}

/// The level a silent device's button raises it to, upstream's quarter of
/// the norm (`cc-volume-slider.c`, `mute_cb`).
pub const RAISED: u8 = 25;

/// What pressing a volume's button asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Press {
    /// The device muted, or not.
    Muted(bool),
    /// The device's volume set to this level, in percent.
    Raised(u8),
}

/// What pressing the button of a volume shown at `level` asks, `muted` or
/// not: a muted device is unmuted, a silent one raised to [`RAISED`], any
/// other muted -- upstream's `mute_cb`.
#[must_use]
pub const fn pressed(level: u8, muted: bool) -> Press {
    if muted {
        Press::Muted(false)
    } else if level == 0 {
        Press::Raised(RAISED)
    } else {
        Press::Muted(true)
    }
}

/// The icon of a volume's button in `direction`, shown at `level` --
/// nothing where it is muted -- upstream's `update_volume_icon`: muted at
/// nothing, low under 30 percent, medium under 70, high from there.
/// Upstream's medium is "over 30 and under 70", which leaves exactly 30
/// percent high; here 30 is medium.
#[must_use]
pub const fn icon(direction: Direction, level: u8) -> &'static str {
    let rank = match level {
        0 => 0,
        1..30 => 1,
        30..70 => 2,
        _ => 3,
    };
    match direction {
        Direction::Output => [
            "audio-volume-muted-symbolic",
            "audio-volume-low-symbolic",
            "audio-volume-medium-symbolic",
            "audio-volume-high-symbolic",
        ][rank],
        Direction::Input => [
            "microphone-sensitivity-muted-symbolic",
            "microphone-sensitivity-low-symbolic",
            "microphone-sensitivity-medium-symbolic",
            "microphone-sensitivity-high-symbolic",
        ][rank],
    }
}

/// The tooltip of a volume's button shown at `level`: "Unmute" at
/// nothing, "Mute" otherwise, upstream's `update_mute_button_tooltip`.
#[must_use]
pub const fn tooltip(level: u8) -> Message {
    if level == 0 {
        messages::UNMUTE
    } else {
        messages::MUTE
    }
}

/// The level a volume is shown at: nothing where it is muted.
fn shown_level(volumes: &[u32], muted: bool) -> u8 {
    if muted { 0 } else { percent(volumes) }
}

/// The requests that set the volume of the device named `name` in
/// `direction` to `percent`, of what the server said of `devices`: a muted
/// device unmuted first, as upstream's `volume_changed_cb` does, then its
/// channels scaled in proportion ([`scaled`]); a device the server has not
/// named is asked as one channel, which the server refuses.
#[must_use]
pub fn volume(devices: &Devices, direction: Direction, name: &str, percent: u8) -> Vec<Request> {
    let device = devices.named(direction, name);
    let mut asked = Vec::new();
    if device.is_some_and(|device| device.muted) {
        asked.push(Request::Mute(direction, name.to_owned(), false));
    }
    let channels = device.map_or_else(|| vec![0], |device| device.volumes.clone());
    asked.push(Request::Volume(
        direction,
        name.to_owned(),
        scaled(&channels, percent),
    ));
    asked
}

/// An entry of a direction's device row: a device, or one of its ports
/// where it has two or more a person can use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice<'a> {
    /// What the entry is named by: the device's name, or with its port's
    /// after a unit separator.
    pub key: String,
    /// What a person is shown: the device's description, or the port's
    /// and the device's, as upstream's `get_device_display_name`.
    pub label: String,
    /// The device.
    pub device: &'a Device,
    /// The port, where the entry is one.
    pub port: Option<&'a Port>,
}

/// What separates a device's name from its port's in an entry's key. An
/// entry is found by its whole key among the entries the page lists, never
/// by splitting one, so a name that held it would only fail to match.
const SEPARATOR: char = '\u{1f}';

/// The entries of `direction`: each device, or each of its ports a person
/// can use -- one not unplugged, or the one in use, which a device keeps
/// for a moment after it is unplugged -- where it has two or more.
#[must_use]
pub fn choices(devices: &Devices, direction: Direction) -> Vec<Choice<'_>> {
    let mut choices = Vec::new();
    for device in devices.listed(direction) {
        let usable: Vec<&Port> = device
            .ports
            .iter()
            .filter(|port| {
                port.available != Availability::No || device.port.as_ref() == Some(&port.name)
            })
            .collect();
        if usable.len() < 2 {
            choices.push(Choice {
                key: device.name.clone(),
                label: device.description.clone(),
                device,
                port: None,
            });
            continue;
        }
        for port in usable {
            choices.push(Choice {
                key: format!("{}{SEPARATOR}{}", device.name, port.name),
                label: format!("{} - {}", port.description, device.description),
                device,
                port: Some(port),
            });
        }
    }
    choices
}

/// The entry of `choices` that stands for `device` as it is: its active
/// port's, or the device's first.
fn active<'a, 'b>(choices: &'b [Choice<'a>], device: &Device) -> Option<&'b Choice<'a>> {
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

/// The requests choosing the entry named `key` of `direction` asks: its
/// port, where the entry is a port the device has not chosen, then the
/// device as the default, where it is not; nothing for an entry the page
/// does not list.
#[must_use]
pub fn chosen(devices: &Devices, direction: Direction, key: &str) -> Vec<Request> {
    let all = choices(devices, direction);
    let Some(choice) = all.iter().find(|choice| choice.key == key) else {
        return Vec::new();
    };
    let mut asked = Vec::new();
    if let Some(port) = choice.port
        && choice.device.port.as_ref() != Some(&port.name)
    {
        asked.push(Request::Port(
            direction,
            choice.device.name.clone(),
            port.name.clone(),
        ));
    }
    let default = match direction {
        Direction::Output => devices.defaults.output.as_deref(),
        Direction::Input => devices.defaults.input.as_deref(),
    };
    if default != Some(choice.device.name.as_str()) {
        asked.push(Request::Default(direction, choice.device.name.clone()));
    }
    asked
}

/// The profiles the card of `device` offers for it, available ones only:
/// those that hold its active port, where its card lists the port, as
/// upstream's `gvc_mixer_ui_device_get_profiles` offers the profiles of a
/// port; else every profile with a device of `direction`.
#[must_use]
pub fn profiles<'a>(
    devices: &'a Devices,
    device: &Device,
    direction: Direction,
) -> Vec<&'a atomos_pulseaudio::cards::Profile> {
    let Some(card) = devices.card(device) else {
        return Vec::new();
    };
    let holding = device
        .port
        .as_ref()
        .and_then(|port| card.ports.iter().find(|candidate| &candidate.name == port));
    card.profiles
        .iter()
        .filter(|profile| profile.available)
        .filter(|profile| match holding {
            Some(port) => port.profiles.contains(&profile.name),
            None => match direction {
                Direction::Output => profile.outputs > 0,
                Direction::Input => profile.inputs > 0,
            },
        })
        .collect()
}

/// The request choosing the profile named `name` for the device shown in
/// `direction` asks: none where it is the card's active one, or not one
/// the page offers.
#[must_use]
pub fn profile(devices: &Devices, direction: Direction, name: &str) -> Option<Request> {
    let device = devices.shown(direction)?;
    let card = devices.card(device)?;
    let offered = profiles(devices, device, direction);
    (card.active.as_deref() != Some(name) && offered.iter().any(|profile| profile.name == name))
        .then(|| Request::Profile(card.index, name.to_owned()))
}

/// What a slider of an output sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lean {
    /// Left against right.
    Balance,
    /// Rear against front.
    Fade,
    /// The subwoofer's level.
    Subwoofer,
}

/// The request moving the slider `lean` of the output named `name` to
/// `value` asks: its channels' volumes balanced or faded, `-1` to `1`, or
/// the subwoofer's level set, nought to one of the norm; none for an
/// output the server does not list.
#[must_use]
pub fn leaned(devices: &Devices, lean: Lean, name: &str, value: f64) -> Option<Request> {
    let device = devices.named(Direction::Output, name)?;
    let volumes = match lean {
        Lean::Balance => channels::balanced(&device.volumes, &device.positions, value),
        Lean::Fade => channels::faded(&device.volumes, &device.positions, value),
        Lean::Subwoofer => {
            let value = if value.is_nan() {
                0.0
            } else {
                value.clamp(0.0, 1.0)
            };
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a share of the norm, between nought and it"
            )]
            let level = (value * f64::from(NORM)).round() as u32;
            channels::set_at(&device.volumes, &device.positions, Position::LFE, level)
        }
    };
    Some(Request::Volume(Direction::Output, name.to_owned(), volumes))
}

/// `value`, between `-1` and `1`, in thousandths, rounded.
fn thousandths(value: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a value between minus one and one, in thousandths"
    )]
    let thousandths = (value.clamp(-1.0, 1.0) * 1000.0).round() as i32;
    thousandths
}

/// A direction's words and actions.
struct Words {
    /// The group's key, and its meter's.
    key: &'static str,
    /// Its title.
    title: Message,
    /// The device's row.
    device: Message,
    /// The profile's row.
    profile: Message,
    /// The volume's row.
    volume: Message,
    /// The row where there is no device, and what it says.
    none: (Message, Message),
    /// The action that chooses the device.
    choose: &'static str,
    /// The action that chooses the profile.
    configure: &'static str,
    /// The action that sets the volume.
    level: &'static str,
    /// The action that mutes.
    mute: &'static str,
}

/// The words of `direction`.
const fn words(direction: Direction) -> Words {
    match direction {
        Direction::Output => Words {
            key: "output",
            title: messages::OUTPUT,
            device: messages::OUTPUT_DEVICE,
            profile: messages::OUTPUT_PROFILE,
            volume: messages::OUTPUT_VOLUME,
            none: (messages::OUTPUT_NONE_TITLE, messages::OUTPUT_NONE),
            choose: actions::OUTPUT,
            configure: actions::OUTPUT_PROFILE,
            level: actions::OUTPUT_VOLUME,
            mute: actions::OUTPUT_MUTE,
        },
        Direction::Input => Words {
            key: "input",
            title: messages::INPUT,
            device: messages::INPUT_DEVICE,
            profile: messages::INPUT_PROFILE,
            volume: messages::INPUT_VOLUME,
            none: (messages::INPUT_NONE_TITLE, messages::INPUT_NONE),
            choose: actions::INPUT,
            configure: actions::INPUT_PROFILE,
            level: actions::INPUT_VOLUME,
            mute: actions::INPUT_MUTE,
        },
    }
}

/// The key of the meter of `direction`'s group: the group's own.
#[must_use]
pub const fn meter(direction: Direction) -> &'static str {
    words(direction).key
}

/// The sliders of the output `shown`: its balance, fade and subwoofer,
/// each where its channels have them, as upstream shows them.
fn sliders(shown: &Device) -> Vec<Row> {
    let positions = &shown.positions;
    let slider = |key: &str, title: Message, action, value: f64, lower| {
        Row::new(
            key,
            Text::of(title),
            Kind::Slider {
                action,
                target: shown.name.clone(),
                value: thousandths(value),
                lower,
            },
        )
    };
    let mut rows = Vec::new();
    if channels::balanceable(positions) {
        let balance = channels::balance(&shown.volumes, positions);
        rows.push(slider(
            "balance",
            messages::BALANCE_TITLE,
            actions::BALANCE,
            balance,
            -1000,
        ));
    }
    if channels::fadeable(positions) {
        let fade = channels::fade(&shown.volumes, positions);
        rows.push(slider(
            "fade",
            messages::FADE_TITLE,
            actions::FADE,
            fade,
            -1000,
        ));
    }
    if channels::subwoofed(positions) {
        let level = channels::level_at(&shown.volumes, positions, Position::LFE);
        let share = f64::from(level) / f64::from(NORM);
        rows.push(slider(
            "subwoofer",
            messages::SUBWOOFER_TITLE,
            actions::SUBWOOFER,
            share,
            0,
        ));
    }
    rows
}

/// The rows of `direction`'s group showing `shown`, its entry `entry` among
/// `all`.
fn device_rows(
    devices: &Devices,
    direction: Direction,
    all: &[Choice<'_>],
    shown: &Device,
    entry: &Choice<'_>,
) -> Vec<Row> {
    let words = words(direction);
    let level = shown_level(&shown.volumes, shown.muted);
    let mut rows = vec![Row::new(
        "device",
        Text::of(words.device),
        Kind::Choices {
            action: words.choose,
            entries: all
                .iter()
                .map(|choice| Entry {
                    name: choice.key.clone(),
                    label: choice.label.clone(),
                })
                .collect(),
            active: entry.key.clone(),
        },
    )];
    let offered = profiles(devices, shown, direction);
    if let (2.., Some(card)) = (offered.len(), devices.card(shown)) {
        rows.push(Row::new(
            "profile",
            Text::of(words.profile),
            Kind::Choices {
                action: words.configure,
                entries: offered
                    .iter()
                    .map(|profile| Entry {
                        name: profile.name.clone(),
                        label: profile.description.clone(),
                    })
                    .collect(),
                active: card.active.clone().unwrap_or_default(),
            },
        ));
    }
    rows.push(
        Row::new(
            "volume",
            Text::of(words.volume),
            Kind::Volume {
                action: words.level,
                mute: words.mute,
                target: shown.name.clone(),
                level,
                muted: shown.muted,
            },
        )
        .with_icon(icon(direction, level)),
    );
    if direction == Direction::Output {
        rows.extend(sliders(shown));
    }
    rows
}

/// The group of `direction` of `devices`.
fn group(devices: &Devices, direction: Direction) -> Group {
    let words = words(direction);
    let all = choices(devices, direction);
    let shown = devices
        .shown(direction)
        .and_then(|shown| Some((shown, active(&all, shown)?)));
    let (header, rows) = match shown {
        None => (
            Vec::new(),
            vec![Row::new(
                "none",
                Text::of(words.none.0),
                Kind::Value(Some(Text::of(words.none.1))),
            )],
        ),
        Some((shown, entry)) => {
            let mut header = vec![Header::Meter(words.key)];
            if direction == Direction::Output {
                header.push(Header::Button {
                    label: messages::TEST,
                    action: actions::TEST,
                    target: shown.name.clone(),
                });
            }
            (header, device_rows(devices, direction, &all, shown, entry))
        }
    };
    Group {
        key: words.key,
        title: Some(Text::of(words.title)),
        description: None,
        header,
        rows,
    }
}

/// The streams of `listed` whose volume a person sets here, by their names
/// as a person reads them: none of the page's own `client`, no sound of the
/// desktop's own (`event`), none without a name, and none whose volume
/// cannot be set -- upstream's `filter_stream`, which knows the volume
/// controls' streams by the `application.id` each gives itself instead.
fn audible(listed: &[Stream], client: Option<u32>) -> Vec<&Stream> {
    let mut seen = BTreeSet::new();
    let mut audible: Vec<&Stream> = listed
        .iter()
        // A stream once, as its index names it: the first the server lists.
        .filter(|stream| seen.insert(stream.index))
        .filter(|stream| {
            client != Some(stream.client)
                && stream.role.as_deref() != Some("event")
                && stream.name.is_some()
                && stream.settable
        })
        .collect();
    audible.sort_by_key(|stream| stream.name.as_deref().map(str::to_lowercase));
    audible
}

/// The applications' volumes: what plays, then what records, each a volume
/// row of its own, upstream's `CcStreamRow`; a row saying nothing plays
/// where nothing does.
#[must_use]
pub fn levels(devices: &Devices) -> Group {
    let mut rows = Vec::new();
    for (direction, listed, key, action, mute) in [
        (
            Direction::Output,
            &devices.playbacks,
            "playback",
            actions::PLAYBACK_VOLUME,
            actions::PLAYBACK_MUTE,
        ),
        (
            Direction::Input,
            &devices.recordings,
            "recording",
            actions::RECORDING_VOLUME,
            actions::RECORDING_MUTE,
        ),
    ] {
        for stream in audible(listed, devices.client) {
            let level = shown_level(&stream.volumes, stream.muted);
            rows.push(
                Row::new(
                    &format!("{key}-{}", stream.index),
                    Text::verbatim(stream.name.as_deref().unwrap_or_default()),
                    Kind::Volume {
                        action,
                        mute,
                        target: stream.index.to_string(),
                        level,
                        muted: stream.muted,
                    },
                )
                .with_icon(icon(direction, level)),
            );
        }
    }
    if rows.is_empty() {
        rows.push(Row::new(
            "none",
            Text::of(messages::NOTHING_PLAYS),
            Kind::Value(None),
        ));
    }
    Group {
        key: "levels",
        title: Some(Text::of(messages::LEVELS)),
        description: None,
        header: Vec::new(),
        rows,
    }
}

/// The stream of `direction` whose index `target` says.
fn stream_of<'a>(devices: &'a Devices, direction: Direction, target: &str) -> Option<&'a Stream> {
    let index: u32 = target.parse().ok()?;
    match direction {
        Direction::Output => &devices.playbacks,
        Direction::Input => &devices.recordings,
    }
    .iter()
    .find(|stream| stream.index == index)
}

/// The requests that set the volume of the stream of `direction` whose
/// index `target` says to `percent`: unmuted first where it is muted, its
/// channels scaled in proportion; none for a stream the server does not
/// list.
#[must_use]
pub fn stream_volume(
    devices: &Devices,
    direction: Direction,
    target: &str,
    percent: u8,
) -> Vec<Request> {
    let Some(stream) = stream_of(devices, direction, target) else {
        return Vec::new();
    };
    let mut asked = Vec::new();
    if stream.muted {
        asked.push(Request::StreamMute(direction, stream.index, false));
    }
    asked.push(Request::StreamVolume(
        direction,
        stream.index,
        scaled(&stream.volumes, percent),
    ));
    asked
}

/// The request muting the stream of `direction` whose index `target` says,
/// or not; none for a stream the server does not list.
#[must_use]
pub fn stream_mute(
    devices: &Devices,
    direction: Direction,
    target: &str,
    muted: bool,
) -> Option<Request> {
    let stream = stream_of(devices, direction, target)?;
    Some(Request::StreamMute(direction, stream.index, muted))
}

/// What the page shows of `devices`.
#[must_use]
pub fn view(devices: &Devices) -> View {
    View {
        groups: vec![
            group(devices, Direction::Output),
            group(devices, Direction::Input),
            levels(devices),
        ],
        status: None,
    }
}

/// The name a screen reader says of the slider of `action`: upstream's
/// accessible labels ("Fade", "Subwoofer", "Balance"), the balance's for
/// any slider of another action.
#[must_use]
pub fn slider_name(action: &str) -> Message {
    match action {
        actions::FADE => messages::FADE,
        actions::SUBWOOFER => messages::SUBWOOFER,
        _ => messages::BALANCE,
    }
}

/// A speaker the test offers: where it sounds, what it is called, and
/// where it stands in the test's plan of the room -- five columns and three
/// rows, the listener in the middle, as upstream's wheel places them round
/// the listener (`cc-output-test-wheel.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Speaker {
    /// Where it sounds.
    pub position: Position,
    /// What it is called.
    pub name: Message,
    /// Its icon, upstream's (`cc-speaker-test-button.c`).
    pub icon: &'static str,
    /// Its column, from the left.
    pub column: u8,
    /// Its row, from the front.
    pub row: u8,
}

/// The speakers of the test, upstream's, in the plan's order.
pub const PLAN: [Speaker; 12] = [
    Speaker {
        position: Position::FRONT_LEFT,
        name: messages::FRONT_LEFT,
        icon: "audio-speaker-left-symbolic",
        column: 0,
        row: 0,
    },
    Speaker {
        position: Position::FRONT_LEFT_OF_CENTRE,
        name: messages::FRONT_LEFT_OF_CENTRE,
        icon: "audio-speaker-front-left-of-center-symbolic",
        column: 1,
        row: 0,
    },
    Speaker {
        position: Position::FRONT_CENTRE,
        name: messages::FRONT_CENTRE,
        icon: "audio-speaker-center-symbolic",
        column: 2,
        row: 0,
    },
    Speaker {
        position: Position::MONO,
        name: messages::MONO,
        icon: "audio-speaker-center-symbolic",
        column: 2,
        row: 0,
    },
    Speaker {
        position: Position::FRONT_RIGHT_OF_CENTRE,
        name: messages::FRONT_RIGHT_OF_CENTRE,
        icon: "audio-speaker-front-right-of-center-symbolic",
        column: 3,
        row: 0,
    },
    Speaker {
        position: Position::FRONT_RIGHT,
        name: messages::FRONT_RIGHT,
        icon: "audio-speaker-right-symbolic",
        column: 4,
        row: 0,
    },
    Speaker {
        position: Position::SIDE_LEFT,
        name: messages::SIDE_LEFT,
        icon: "audio-speaker-left-side-symbolic",
        column: 0,
        row: 1,
    },
    Speaker {
        position: Position::LFE,
        name: messages::SUBWOOFER,
        icon: "audio-subwoofer-symbolic",
        column: 2,
        row: 1,
    },
    Speaker {
        position: Position::SIDE_RIGHT,
        name: messages::SIDE_RIGHT,
        icon: "audio-speaker-right-side-symbolic",
        column: 4,
        row: 1,
    },
    Speaker {
        position: Position::REAR_LEFT,
        name: messages::REAR_LEFT,
        icon: "audio-speaker-left-back-symbolic",
        column: 0,
        row: 2,
    },
    Speaker {
        position: Position::REAR_CENTRE,
        name: messages::REAR_CENTRE,
        icon: "audio-speaker-center-back-symbolic",
        column: 2,
        row: 2,
    },
    Speaker {
        position: Position::REAR_RIGHT,
        name: messages::REAR_RIGHT,
        icon: "audio-speaker-right-back-symbolic",
        column: 4,
        row: 2,
    },
];

/// The speakers of the output `device` the test offers: each of its
/// channels upstream's test has a button for, in the plan's order -- a
/// mono channel in the front centre's place, which a device with both
/// keeps for the centre, as upstream does.
#[must_use]
pub fn speakers(device: &Device) -> Vec<Speaker> {
    let centred = device.positions.contains(&Position::FRONT_CENTRE);
    PLAN.iter()
        .filter(|speaker| device.positions.contains(&speaker.position))
        .filter(|speaker| !(speaker.position == Position::MONO && centred))
        .copied()
        .collect()
}

/// The rate of the test's sound.
pub const TEST_RATE: u32 = 48_000;

/// How long the test's sound lasts, in samples: one second.
const TEST_LENGTH: usize = 48_000;

/// How long the test's sound rises and falls, in samples: 10 ms each, so
/// that it starts and ends without a click.
const TEST_EDGE: usize = 480;

/// The level of the test's sound: its loudest sample at half of full
/// scale, -6 dBFS, room for any speaker without clipping.
pub const TEST_PEAK: f32 = 0.5;

/// The test's sound: a second of pink noise at [`TEST_RATE`] -- equal
/// energy in every octave, the signal speakers are told apart and levelled
/// by (IEC 60268-1's simulated programme signal is pink noise) -- rising
/// and falling over 10 ms. Upstream plays a voice naming each speaker, from
/// the freedesktop sound theme's Ogg Vorbis files; that needs a Vorbis
/// decoder in the Settings' process, which decision 0241 keeps free of a
/// sound library. The noise is made here, the same every time: white noise
/// drawn from the workspace's seeded stream of a fixed seed, filtered to
/// pink by Paul Kellet's economy filter (three first-order sections, within
/// 0.5 dB of -3 dB per octave above 9 Hz), then scaled to [`TEST_PEAK`].
#[must_use]
pub fn test_sound() -> Vec<f32> {
    let mut stream = Seeded::new(0x1234_5678);
    let mut white = || {
        // The draw's top 24 bits, which a float holds exactly, between -1
        // and 1.
        #[expect(clippy::cast_precision_loss, reason = "24 bits, exact in a float")]
        let unit = (stream.draw() >> 40) as f32 / 8_388_608.0;
        unit - 1.0
    };
    let (mut first, mut second, mut third) = (0.0_f32, 0.0_f32, 0.0_f32);
    let mut sound: Vec<f32> = (0..TEST_LENGTH)
        .map(|_| {
            let white = white();
            first = 0.997_65 * first + white * 0.099_046;
            second = 0.963 * second + white * 0.296_516_4;
            third = 0.57 * third + white * 1.052_691_3;
            first + second + third + white * 0.1848
        })
        .collect();
    let loudest = sound
        .iter()
        .fold(0.0_f32, |loudest, sample| loudest.max(sample.abs()));
    // The stream's seed is fixed and its noise never silent: its loudest
    // sample is above zero, as the model's tests see.
    let gain = TEST_PEAK / loudest;
    let length = sound.len();
    for (at, sample) in sound.iter_mut().enumerate() {
        let edge = at.min(length - 1 - at).min(TEST_EDGE);
        #[expect(clippy::cast_precision_loss, reason = "at most the edge's 480 samples")]
        let rise = edge as f32 / TEST_EDGE as f32;
        *sample *= gain * rise;
    }
    sound
}

/// Every message the page can show.
#[must_use]
pub(crate) fn all() -> Vec<Message> {
    let mut all = vec![
        messages::OUTPUT,
        messages::OUTPUT_DEVICE,
        messages::OUTPUT_PROFILE,
        messages::OUTPUT_VOLUME,
        messages::BALANCE_TITLE,
        messages::FADE_TITLE,
        messages::SUBWOOFER_TITLE,
        messages::BALANCE,
        messages::FADE,
        messages::SUBWOOFER,
        messages::TEST,
        messages::TEST_SPEAKERS,
        messages::SELECT_SPEAKER,
        messages::OUTPUT_NONE_TITLE,
        messages::OUTPUT_NONE,
        messages::INPUT,
        messages::INPUT_DEVICE,
        messages::INPUT_PROFILE,
        messages::INPUT_VOLUME,
        messages::INPUT_NONE_TITLE,
        messages::INPUT_NONE,
        messages::MUTE,
        messages::UNMUTE,
        messages::VOLUME,
        messages::LEVELS,
        messages::NOTHING_PLAYS,
        messages::METER_UNSTARTED,
        messages::TEST_UNSTARTED,
    ];
    for speaker in PLAN {
        if !all.contains(&speaker.name) {
            all.push(speaker.name);
        }
    }
    all
}

#[cfg(test)]
mod tests;
