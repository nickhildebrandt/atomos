// SPDX-License-Identifier: Apache-2.0

//! The devices of a direction as a person chooses among them: each device,
//! or each of its ports a person can use where it has two or more, as
//! GNOME's `GvcMixerUIDevice` lists a card's ports -- each entry named as
//! the desktop names a sound device ([`atomos_device_presentation::sound`])
//! -- and the requests choosing one asks. Both clients of the server that
//! offer a choice of device, Settings' Sound page and the settings
//! daemon's sound for the quick settings, list by this one function, so
//! that one device is one entry with one name in both.

use atomos_device_presentation::sound::{self, Entry};

use crate::cards::Card;
use crate::{Availability, Device, Direction, Port, Request};

/// What separates a device's name from its port's in an entry's key. An
/// entry is found by its whole key among the entries listed, never by
/// splitting one, so a name that held it would only fail to match.
const SEPARATOR: char = '\u{1f}';

/// The form factor of a card that is the machine's own.
const BUILT_IN: &str = "internal";

/// An entry of a direction's choice of device: a device, or one of its
/// ports where it has two or more a person can use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice<'a> {
    /// What the entry is named by: the device's name, or with its port's
    /// after a unit separator.
    pub key: String,
    /// What a person is shown ([`sound::names`]).
    pub label: String,
    /// The device.
    pub device: &'a Device,
    /// The port, where the entry is one.
    pub port: Option<&'a Port>,
}

/// The entries of `devices` a person may choose -- no monitor of a sink,
/// which upstream does not offer as an input, and none without a channel,
/// which has no volume to set --, each device or each of its ports a
/// person can use -- one not unplugged, or the one in use, which a device
/// keeps for a moment after it is unplugged -- where it has two or more; each
/// named among the others by its port -- the entry's own, or the device's
/// active one -- and its card among `cards`.
#[must_use]
pub fn choices<'a>(
    devices: impl IntoIterator<Item = &'a Device>,
    cards: &[Card],
) -> Vec<Choice<'a>> {
    let mut listed: Vec<(&Device, Option<&Port>)> = Vec::new();
    let chosen = devices
        .into_iter()
        .filter(|device| !device.monitor && !device.volumes.is_empty());
    for device in chosen {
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
    // into first, then the key (`sound::Entry::identity`).
    let identities: Vec<String> = listed
        .iter()
        .zip(&keys)
        .map(|(&(device, _), key)| {
            card_of(device, cards)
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
            card: card_of(device, cards).map(|card| sound::Card {
                description: &card.description,
                built_in: card.form_factor.as_deref() == Some(BUILT_IN),
            }),
        })
        .collect();
    let labels = sound::names(&entries);
    listed
        .into_iter()
        .zip(keys.iter().cloned().zip(labels))
        .map(|((device, port), (key, label))| Choice {
            key,
            label,
            device,
            port,
        })
        .collect()
}

/// The card of `cards` `device` is on.
fn card_of<'a>(device: &Device, cards: &'a [Card]) -> Option<&'a Card> {
    let index = device.card?;
    cards.iter().find(|card| card.index == index)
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

/// The requests choosing the entry named `key` of `choices`, of
/// `direction`, asks where the server's default is `default`: its port,
/// where the entry is a port the device has not chosen, then the device as
/// the default, where it is not -- GNOME's
/// `gvc_mixer_control_change_output`; nothing for an entry not listed.
#[must_use]
pub fn chosen(
    choices: &[Choice<'_>],
    direction: Direction,
    default: Option<&str>,
    key: &str,
) -> Vec<Request> {
    let Some(choice) = choices.iter().find(|choice| choice.key == key) else {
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
    if default != Some(choice.device.name.as_str()) {
        asked.push(Request::Default(direction, choice.device.name.clone()));
    }
    asked
}

#[cfg(test)]
mod tests {
    use super::{Choice, active, choices, chosen};
    use crate::cards::Card;
    use crate::channels::Position;
    use crate::{Availability, Device, Direction, NORM, Port, Request};

    /// A port of `name`, described as `description`, available as
    /// `available` says.
    fn port(name: &str, description: &str, available: Availability) -> Port {
        Port {
            name: name.to_owned(),
            description: description.to_owned(),
            available,
        }
    }

    /// A stereo device of `name`, described as `description`, on the card
    /// of `card`, its `ports` and the first of them active.
    fn device(name: &str, description: &str, card: Option<u32>, ports: Vec<Port>) -> Device {
        Device {
            name: name.to_owned(),
            description: description.to_owned(),
            volumes: vec![NORM; 2],
            positions: vec![Position::FRONT_LEFT, Position::FRONT_RIGHT],
            muted: false,
            monitor: false,
            card,
            port: ports.first().map(|port| port.name.clone()),
            ports,
            form_factor: None,
        }
    }

    /// The card of `index`, described as `description`, of `form_factor`.
    fn card(index: u32, description: &str, form_factor: Option<&str>) -> Card {
        Card {
            index,
            name: format!("alsa_card.{index}"),
            description: description.to_owned(),
            form_factor: form_factor.map(str::to_owned),
            bus_path: None,
            profiles: Vec::new(),
            active: None,
            ports: Vec::new(),
        }
    }

    /// A laptop's sink and a USB headset's, as `PipeWire` 1.4's
    /// `PulseAudio` server describes them (`spa/plugins/alsa/acp`'s paths
    /// and `Built-in Audio` for a card of the form factor `internal`), the
    /// line out unplugged.
    fn laptop_and_headset() -> (Vec<Device>, Vec<Card>) {
        let laptop = device(
            "alsa_output.pci-0000_00_1f.3.analog-stereo",
            "Built-in Audio Analog Stereo",
            Some(0),
            vec![
                port("analog-output-speaker", "Speakers", Availability::Unknown),
                port("analog-output-headphones", "Headphones", Availability::Yes),
                port("analog-output-lineout", "Line Out", Availability::No),
            ],
        );
        let headset = device(
            "alsa_output.usb-C-Media_USB_Headphone_Set-00.analog-stereo",
            "C-Media USB Headphone Set Analog Stereo",
            Some(1),
            vec![port(
                "analog-output",
                "Analog Output",
                Availability::Unknown,
            )],
        );
        let cards = vec![
            card(0, "Built-in Audio", Some("internal")),
            card(1, "C-Media USB Headphone Set", None),
        ];
        (vec![laptop, headset], cards)
    }

    /// Each choice's key and label.
    fn listed(choices: &[Choice<'_>]) -> Vec<(String, String)> {
        choices
            .iter()
            .map(|choice| (choice.key.clone(), choice.label.clone()))
            .collect()
    }

    #[test]
    fn a_device_s_usable_ports_are_entries_each_named_among_the_others() {
        // Requirement: M22.137, ports; clarity round 3, root D1, one name
        // for one device. Technique: partition (a built-in card's two
        // usable ports and an unplugged one, a headset's one port, a
        // device without a card). Oracle: GNOME's `GvcMixerUIDevice`
        // entries, named by the desktop's table
        // (`atomos_device_presentation::sound`).
        let (mut devices, cards) = laptop_and_headset();
        devices.push(device("null", "Dummy Output", None, Vec::new()));
        let all = choices(&devices, &cards);
        assert_eq!(
            listed(&all),
            [
                (
                    "alsa_output.pci-0000_00_1f.3.analog-stereo\u{1f}analog-output-speaker"
                        .to_owned(),
                    "Speakers".to_owned()
                ),
                (
                    "alsa_output.pci-0000_00_1f.3.analog-stereo\u{1f}analog-output-headphones"
                        .to_owned(),
                    "Headphones".to_owned()
                ),
                (
                    "alsa_output.usb-C-Media_USB_Headphone_Set-00.analog-stereo".to_owned(),
                    "Analog Output \u{2013} C-Media USB Headphone Set".to_owned()
                ),
                ("null".to_owned(), "Dummy Output".to_owned()),
            ]
        );
        // The entry of a device as it is: its active port's, or its first.
        assert_eq!(
            active(&all, &devices[0]).map(|choice| choice.label.as_str()),
            Some("Speakers")
        );
        devices[0].port = Some("analog-output-lineout".to_owned());
        let all = choices(&devices, &cards);
        assert_eq!(all.len(), 5, "the port in use is an entry while it is");
        assert_eq!(
            active(&all, &devices[0]).map(|choice| choice.label.as_str()),
            Some("Line Out")
        );
        devices[0].port = Some("spdif".to_owned());
        let all = choices(&devices, &cards);
        assert_eq!(
            active(&all, &devices[0]).map(|choice| choice.label.as_str()),
            Some("Speakers")
        );
        assert_eq!(
            active(&all, &device("gone", "Gone", None, Vec::new())),
            None
        );
    }

    #[test]
    fn a_sink_is_the_desktop_s_output_and_a_source_its_input() {
        // Requirement: clarity round 3, root D1: one direction across the
        // desktop. Technique: every direction. Oracle: the protocol's sink
        // is a device sound goes to.
        use atomos_device_presentation::sound;
        assert_eq!(
            sound::Direction::from(Direction::Output),
            sound::Direction::Output
        );
        assert_eq!(
            sound::Direction::from(Direction::Input),
            sound::Direction::Input
        );
    }

    #[test]
    fn a_monitor_and_a_device_without_a_channel_are_no_entries() {
        // Requirement: clarity round 3, root D1: both readers list the same
        // devices. Technique: partition (a monitor, a device of no channel,
        // a device to choose). Oracle: upstream offers no monitor as an
        // input, and a device without a channel has no volume to set.
        let mut monitor = device("speakers.monitor", "Monitor of Speakers", None, Vec::new());
        monitor.monitor = true;
        let mut silent = device("silent", "No Channel", None, Vec::new());
        silent.volumes.clear();
        let microphone = device("microphone", "Microphone", None, Vec::new());
        let keys: Vec<String> = choices([&monitor, &silent, &microphone], &[])
            .into_iter()
            .map(|choice| choice.key)
            .collect();
        assert_eq!(keys, ["microphone"]);
    }

    #[test]
    fn two_of_one_headset_are_numbered_by_where_they_are_plugged_in() {
        // Requirement: the coordinator's ruling on finding 5 of the
        // soundnames review: twins numbered in the order of their bus
        // paths, the same in every list. Technique: the server's names in
        // the order opposite to the bus paths', listed either way; a twin
        // whose card says no bus path. Oracle: the ruling's form, "Headset",
        // "Headset 2".
        let headset = |name: &str, card| {
            device(
                name,
                "C-Media USB Headphone Set Analog Stereo",
                Some(card),
                vec![port(
                    "analog-output",
                    "Analog Output",
                    Availability::Unknown,
                )],
            )
        };
        let plugged = |index, place: Option<&str>| Card {
            bus_path: place.map(str::to_owned),
            ..card(index, "C-Media USB Headphone Set", None)
        };
        // The server named the one on the second USB port first.
        let devices = [
            headset("alsa_output.usb-C-Media-00.analog-stereo", 1),
            headset("alsa_output.usb-C-Media-00.analog-stereo.2", 2),
        ];
        let cards = [
            plugged(1, Some("pci-0000:00:14.0-usb-0:2:1.0")),
            plugged(2, Some("pci-0000:00:14.0-usb-0:1:1.0")),
        ];
        let named = |devices: &[Device]| -> Vec<(String, String)> {
            choices(devices, &cards)
                .into_iter()
                .map(|choice| (choice.device.name.clone(), choice.label))
                .collect()
        };
        let mut expected = vec![
            (
                devices[0].name.clone(),
                "Analog Output \u{2013} C-Media USB Headphone Set 2".to_owned(),
            ),
            (
                devices[1].name.clone(),
                "Analog Output \u{2013} C-Media USB Headphone Set".to_owned(),
            ),
        ];
        assert_eq!(named(&devices), expected);
        let turned = [devices[1].clone(), devices[0].clone()];
        expected.reverse();
        assert_eq!(named(&turned), expected, "the same in either order");
        // Without a bus path, the server's names order them.
        let unplaced = [plugged(1, None), plugged(2, None)];
        let labels: Vec<String> = choices(&devices, &unplaced)
            .into_iter()
            .map(|choice| choice.label)
            .collect();
        assert_eq!(
            labels,
            [
                "Analog Output \u{2013} C-Media USB Headphone Set",
                "Analog Output \u{2013} C-Media USB Headphone Set 2"
            ]
        );
    }

    #[test]
    fn two_cards_of_the_same_ports_are_told_apart_by_their_cards() {
        // Requirement: clarity round 3, root D1. Technique: partition (two
        // USB cards of one port's name; the built-in card's microphone
        // jack beside a headset's microphone). Oracle: the desktop's table:
        // the port and the card where a port's name is shared.
        let devices = [
            device(
                "alsa_output.usb-Burr-Brown_USB_Audio_CODEC-00.analog-stereo",
                "USB Audio CODEC Analog Stereo",
                Some(2),
                vec![port(
                    "analog-output",
                    "Analog Output",
                    Availability::Unknown,
                )],
            ),
            device(
                "alsa_output.usb-C-Media_USB_Headphone_Set-00.analog-stereo",
                "C-Media USB Headphone Set Analog Stereo",
                Some(1),
                vec![port(
                    "analog-output",
                    "Analog Output",
                    Availability::Unknown,
                )],
            ),
        ];
        let cards = [
            card(1, "C-Media USB Headphone Set", None),
            card(2, "USB Audio CODEC", None),
        ];
        let labels: Vec<String> = choices(&devices, &cards)
            .into_iter()
            .map(|choice| choice.label)
            .collect();
        assert_eq!(
            labels,
            [
                "Analog Output \u{2013} USB Audio CODEC",
                "Analog Output \u{2013} C-Media USB Headphone Set"
            ]
        );
        let microphones = [
            device(
                "alsa_input.pci-0000_00_1f.3.analog-stereo",
                "Built-in Audio Analog Stereo",
                Some(0),
                vec![
                    port(
                        "analog-input-internal-mic",
                        "Internal Microphone",
                        Availability::Unknown,
                    ),
                    port("analog-input-mic", "Microphone", Availability::Yes),
                ],
            ),
            device(
                "alsa_input.usb-C-Media_USB_Headphone_Set-00.mono-fallback",
                "C-Media USB Headphone Set Mono",
                Some(1),
                vec![port(
                    "analog-input-mic",
                    "Microphone",
                    Availability::Unknown,
                )],
            ),
        ];
        let cards = [
            card(0, "Built-in Audio", Some("internal")),
            card(1, "C-Media USB Headphone Set", None),
        ];
        let labels: Vec<String> = choices(&microphones, &cards)
            .into_iter()
            .map(|choice| choice.label)
            .collect();
        assert_eq!(
            labels,
            [
                "Internal Microphone",
                "Microphone \u{2013} Built-in Audio",
                "Microphone \u{2013} C-Media USB Headphone Set"
            ]
        );
    }

    #[test]
    fn choosing_an_entry_asks_its_port_and_then_its_device() {
        // Requirement: M22.137. Technique: partition (the entry in use, a
        // port of the default, another device, a port of a device that is
        // not the default, an entry not listed). Oracle: upstream's
        // `gvc_mixer_control_change_output`.
        let (devices, cards) = laptop_and_headset();
        let all = choices(&devices, &cards);
        let laptop = "alsa_output.pci-0000_00_1f.3.analog-stereo";
        let headset = "alsa_output.usb-C-Media_USB_Headphone_Set-00.analog-stereo";
        let headphones = format!("{laptop}\u{1f}analog-output-headphones");
        let speakers = format!("{laptop}\u{1f}analog-output-speaker");
        let output = Direction::Output;
        assert_eq!(chosen(&all, output, Some(laptop), &speakers), []);
        assert_eq!(
            chosen(&all, output, Some(laptop), &headphones),
            [Request::Port(
                output,
                laptop.to_owned(),
                "analog-output-headphones".to_owned()
            )]
        );
        assert_eq!(
            chosen(&all, output, Some(laptop), headset),
            [Request::Default(output, headset.to_owned())]
        );
        assert_eq!(
            chosen(&all, output, None, &headphones),
            [
                Request::Port(
                    output,
                    laptop.to_owned(),
                    "analog-output-headphones".to_owned()
                ),
                Request::Default(output, laptop.to_owned()),
            ]
        );
        assert_eq!(chosen(&all, output, Some(laptop), "gone"), []);
    }
}
