// SPDX-License-Identifier: Apache-2.0

//! One machine's sound devices as PipeWire's `PulseAudio` server describes
//! them: the fixture both readers of the sound are shown from -- the
//! desktop shell through the settings daemon, which reads it over
//! PipeWire's own protocol ([`spa_availability`]), the Settings through
//! the `PulseAudio` protocol itself (decisions 0215 and 0241) --, so that
//! a window test of each holds one device to one name and one icon
//! (clarity round 3, root D1).
//!
//! A laptop with a USB headset plugged in. Its words are those PipeWire
//! 1.4's ALSA card profiles give (`spa/plugins/alsa/acp`): the card of the
//! form factor `internal` described "Built-in Audio", a device the card's
//! description and its profile's ("Built-in Audio Analog Stereo"), a port
//! its path's ("Speakers", "Headphones", "Internal Microphone",
//! "Microphone", "Analog Output"); a USB card its product's name. The
//! laptop's headphone and microphone jacks are empty, so that each of its
//! devices is one entry, named by the port it is on.
//!
//! [`server`] plays a sound server that holds it, or any graph a test lays
//! out, so that each reader reads it over the protocol as it reads the
//! person's; [`unreadable`], a source among them described with bytes that
//! are no UTF-8.

pub mod server;
pub mod unreadable;

use atomos_pulseaudio::cards::Card;
use atomos_pulseaudio::channels::Position;
use atomos_pulseaudio::{Availability, Defaults, Device, NORM, Port};

/// The laptop's speakers: its default output.
pub const SPEAKERS: &str = "alsa_output.pci-0000_00_1f.3.analog-stereo";

/// The headset's output.
pub const HEADSET: &str = "alsa_output.usb-C-Media_USB_Headphone_Set-00.analog-stereo";

/// The laptop's microphone: its default input.
pub const MICROPHONE: &str = "alsa_input.pci-0000_00_1f.3.analog-stereo";

/// The headset's microphone.
pub const HEADSET_MICROPHONE: &str = "alsa_input.usb-C-Media_USB_Headphone_Set-00.mono-fallback";

/// The fixture's devices and cards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// The server's defaults.
    pub defaults: Defaults,
    /// Its sinks.
    pub outputs: Vec<Device>,
    /// Its sources, the speakers' monitor among them.
    pub inputs: Vec<Device>,
    /// Its cards.
    pub cards: Vec<Card>,
}

/// A port of `name`, described as `description`, available as `available`
/// says.
fn port(name: &str, description: &str, available: Availability) -> Port {
    Port {
        name: name.to_owned(),
        description: description.to_owned(),
        available,
    }
}

/// Whether something is plugged into `port`, as SPA numbers it
/// (`SPA_PARAM_AVAILABILITY_*`: 0 unknown, 1 not, 2 so): the fixture's
/// ports for a reader of the sound over PipeWire's own protocol, the
/// settings daemon's (decision 0241, amended 2026-12-29), whose test plays
/// each as a route of its card.
#[must_use]
pub const fn spa_availability(port: &Port) -> u32 {
    match port.available {
        Availability::Unknown => 0,
        Availability::No => 1,
        Availability::Yes => 2,
    }
}

/// A device of `name`, described as `description`, its channels at
/// `positions` each at `percent` of the norm, on the card of `card`, its
/// `ports` and the first of them active.
fn device(
    (name, description): (&str, &str),
    positions: &[Position],
    percent: u32,
    card: u32,
    ports: Vec<Port>,
) -> Device {
    Device {
        name: name.to_owned(),
        description: description.to_owned(),
        volumes: vec![NORM * percent / 100; positions.len()],
        positions: positions.to_vec(),
        muted: false,
        monitor: false,
        card: Some(card),
        port: ports.first().map(|port| port.name.clone()),
        ports,
        form_factor: None,
    }
}

/// A card of `index`, `name`, described as `description`, built in or not,
/// plugged in at `place`, its bus path.
fn card(index: u32, (name, place): (&str, &str), description: &str, built_in: bool) -> Card {
    Card {
        index,
        name: name.to_owned(),
        description: description.to_owned(),
        form_factor: built_in.then(|| "internal".to_owned()),
        bus_path: Some(place.to_owned()),
        profiles: Vec::new(),
        active: None,
        ports: Vec::new(),
    }
}

/// The laptop with the headset: its speakers at half and its microphone at
/// 70 %, each the default.
#[must_use]
pub fn laptop_with_headset() -> Machine {
    let stereo = [Position::FRONT_LEFT, Position::FRONT_RIGHT];
    let mut monitor = device(
        (
            "alsa_output.pci-0000_00_1f.3.analog-stereo.monitor",
            "Monitor of Built-in Audio Analog Stereo",
        ),
        &stereo,
        100,
        0,
        Vec::new(),
    );
    monitor.monitor = true;
    Machine {
        defaults: Defaults {
            output: Some(SPEAKERS.to_owned()),
            input: Some(MICROPHONE.to_owned()),
        },
        outputs: vec![
            device(
                (SPEAKERS, "Built-in Audio Analog Stereo"),
                &stereo,
                50,
                0,
                vec![
                    port("analog-output-speaker", "Speakers", Availability::Unknown),
                    port("analog-output-headphones", "Headphones", Availability::No),
                ],
            ),
            device(
                (HEADSET, "C-Media USB Headphone Set Analog Stereo"),
                &stereo,
                80,
                1,
                vec![port(
                    "analog-output",
                    "Analog Output",
                    Availability::Unknown,
                )],
            ),
        ],
        inputs: vec![
            device(
                (MICROPHONE, "Built-in Audio Analog Stereo"),
                &stereo,
                70,
                0,
                vec![
                    port(
                        "analog-input-internal-mic",
                        "Internal Microphone",
                        Availability::Unknown,
                    ),
                    port("analog-input-mic", "Microphone", Availability::No),
                ],
            ),
            device(
                (HEADSET_MICROPHONE, "C-Media USB Headphone Set Mono"),
                &[Position::MONO],
                100,
                1,
                vec![port(
                    "analog-input-mic",
                    "Microphone",
                    Availability::Unknown,
                )],
            ),
            monitor,
        ],
        cards: vec![
            card(
                0,
                ("alsa_card.pci-0000_00_1f.3", "pci-0000:00:1f.3"),
                "Built-in Audio",
                true,
            ),
            card(
                1,
                (
                    "alsa_card.usb-C-Media_USB_Headphone_Set-00",
                    "pci-0000:00:14.0-usb-0:2:1.0",
                ),
                "C-Media USB Headphone Set",
                false,
            ),
        ],
    }
}

/// A state of the fixture's output, the speakers: the three a volume's
/// button draws apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// At half, not muted: the medium level's icon.
    Half,
    /// At half, muted: the muted icon.
    Muted,
    /// At nought, not muted: the lowest level's icon, not the muted one.
    Silent,
}

impl State {
    /// Every state, in this order.
    pub const ALL: [Self; 3] = [Self::Half, Self::Muted, Self::Silent];
}

/// The laptop with the headset, its speakers in `state`.
#[must_use]
pub fn laptop_at(state: State) -> Machine {
    let mut machine = laptop_with_headset();
    machine
        .outputs
        .iter_mut()
        .filter(|device| device.name == SPEAKERS)
        .for_each(|speakers| match state {
            State::Half => {}
            State::Muted => speakers.muted = true,
            State::Silent => speakers.volumes = vec![0; speakers.volumes.len()],
        });
    machine
}

/// What every reader of the sound shows of the fixture in a state: the
/// oracle the settings daemon's publishing, the shell's quick settings
/// and the Settings' Sound page are each held to -- written out here, not
/// derived, so that none of them is its own oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The outputs, each its key and its name, in the server's order.
    pub outputs: Vec<(&'static str, &'static str)>,
    /// The key of the output in use.
    pub output: &'static str,
    /// The output's volume, in percent.
    pub output_volume: u8,
    /// Whether the output is muted.
    pub output_muted: bool,
    /// The output's icon.
    pub output_icon: &'static str,
    /// The inputs, each its key and its name.
    pub inputs: Vec<(&'static str, &'static str)>,
    /// The key of the input in use.
    pub input: &'static str,
    /// The input's volume, in percent.
    pub input_volume: u8,
}

/// The output's name: the laptop's own card's port alone.
pub const SPEAKERS_NAME: &str = "Speakers";

/// The headset's output's name: its port and its card.
pub const HEADSET_NAME: &str = "Analog Output \u{2013} C-Media USB Headphone Set";

/// The laptop's microphone's name.
pub const MICROPHONE_NAME: &str = "Internal Microphone";

/// The headset's microphone's name.
pub const HEADSET_MICROPHONE_NAME: &str = "Microphone \u{2013} C-Media USB Headphone Set";

/// What every reader shows of [`laptop_at`]`(state)`.
#[must_use]
pub fn shown(state: State) -> Shown {
    let (output_volume, output_muted, output_icon) = match state {
        State::Half => (50, false, "audio-volume-medium-symbolic"),
        State::Muted => (50, true, "audio-volume-muted-symbolic"),
        State::Silent => (0, false, "audio-volume-low-symbolic"),
    };
    Shown {
        outputs: vec![(SPEAKERS, SPEAKERS_NAME), (HEADSET, HEADSET_NAME)],
        output: SPEAKERS,
        output_volume,
        output_muted,
        output_icon,
        inputs: vec![
            (MICROPHONE, MICROPHONE_NAME),
            (HEADSET_MICROPHONE, HEADSET_MICROPHONE_NAME),
        ],
        input: MICROPHONE,
        input_volume: 70,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        HEADSET, HEADSET_MICROPHONE, MICROPHONE, SPEAKERS, State, laptop_at, laptop_with_headset,
        shown,
    };

    #[test]
    fn the_fixture_s_devices_are_on_its_cards_and_its_defaults_among_them() {
        // Requirement: clarity round 3, root D1: one fixture both readers
        // show. Technique: every device. Oracle: the protocol's relations:
        // a device names a card the server lists, an active port it has,
        // and the defaults name devices it lists; one monitor, an input.
        let machine = laptop_with_headset();
        let names: Vec<&str> = machine
            .outputs
            .iter()
            .chain(&machine.inputs)
            .map(|device| device.name.as_str())
            .collect();
        for name in [SPEAKERS, HEADSET, MICROPHONE, HEADSET_MICROPHONE] {
            assert!(names.contains(&name), "{name}");
        }
        for device in machine.outputs.iter().chain(&machine.inputs) {
            assert!(
                machine
                    .cards
                    .iter()
                    .any(|card| Some(card.index) == device.card),
                "{}",
                device.name
            );
            assert!(
                device
                    .port
                    .as_ref()
                    .is_none_or(|port| device.ports.iter().any(|listed| &listed.name == port)),
                "{}",
                device.name
            );
        }
        assert_eq!(machine.defaults.output.as_deref(), Some(SPEAKERS));
        assert_eq!(machine.defaults.input.as_deref(), Some(MICROPHONE));
        let monitors: Vec<bool> = machine.inputs.iter().map(|device| device.monitor).collect();
        assert_eq!(monitors, [false, false, true]);
        assert_eq!(
            machine
                .cards
                .iter()
                .filter(|card| card.form_factor.is_some())
                .count(),
            1,
            "the laptop's own card alone is built in"
        );
    }

    #[test]
    fn each_state_changes_the_speakers_alone() {
        // Requirement: the soundnames review, finding 6: three states of
        // one output on both surfaces. Technique: every state. Oracle: the
        // fixture at half, the speakers muted or silenced and nothing else.
        let half = laptop_with_headset();
        assert_eq!(laptop_at(State::Half), half);
        for state in [State::Muted, State::Silent] {
            let mut changed = laptop_at(state);
            assert_ne!(changed, half, "{state:?}");
            changed.outputs[0].clone_from(&half.outputs[0]);
            assert_eq!(changed, half, "{state:?}");
        }
        assert!(laptop_at(State::Muted).outputs[0].muted);
        assert!(
            laptop_at(State::Silent).outputs[0]
                .volumes
                .iter()
                .all(|volume| *volume == 0)
        );
        assert_eq!(State::ALL.len(), 3);
    }

    #[test]
    fn what_is_shown_names_the_fixture_s_own_devices_in_its_state() {
        // Requirement: the soundnames review, finding 6. Technique: every
        // state. Oracle: the fixture: every key a device of its direction,
        // the ones in use its defaults, the volume and muting its own.
        for state in State::ALL {
            let machine = laptop_at(state);
            let shown = shown(state);
            let names = |devices: &[atomos_pulseaudio::Device]| -> Vec<String> {
                devices.iter().map(|device| device.name.clone()).collect()
            };
            for (key, _) in &shown.outputs {
                assert!(names(&machine.outputs).contains(&(*key).to_owned()));
            }
            for (key, _) in &shown.inputs {
                assert!(names(&machine.inputs).contains(&(*key).to_owned()));
            }
            assert_eq!(machine.defaults.output.as_deref(), Some(shown.output));
            assert_eq!(machine.defaults.input.as_deref(), Some(shown.input));
            let speakers = &machine.outputs[0];
            assert_eq!(speakers.muted, shown.output_muted, "{state:?}");
            assert_eq!(
                atomos_pulseaudio::percent(&speakers.volumes),
                shown.output_volume,
                "{state:?}"
            );
            assert_eq!(
                atomos_pulseaudio::percent(&machine.inputs[0].volumes),
                shown.input_volume
            );
        }
    }
}
