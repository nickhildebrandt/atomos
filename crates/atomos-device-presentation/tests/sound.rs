// SPDX-License-Identifier: Apache-2.0

//! A sound device as a person is shown it: the icon over every level and
//! muting, held to the icon theme's level names; the names of the devices
//! of three machines, held to a table that writes GNOME main's form and
//! KDE's rule beside the desktop's; and the names of any list, each told
//! from the others.

use atomos_device_presentation::sound::{self, Card, Direction, Entry, Press, messages};
use proptest::prelude::*;

/// The icon theme's names of a direction's levels, muted first: the
/// oracle (Adwaita's `status` icons).
fn theme(direction: Direction) -> [&'static str; 4] {
    match direction {
        Direction::Output => [
            "audio-volume-muted-symbolic",
            "audio-volume-low-symbolic",
            "audio-volume-medium-symbolic",
            "audio-volume-high-symbolic",
        ],
        Direction::Input => [
            "microphone-sensitivity-muted-symbolic",
            "microphone-sensitivity-low-symbolic",
            "microphone-sensitivity-medium-symbolic",
            "microphone-sensitivity-high-symbolic",
        ],
    }
}

#[test]
fn the_icon_s_thirds_end_at_a_third_and_two_thirds_of_the_norm() {
    // Requirement: clarity round 3, root D1. Technique: boundary values
    // (0, 1, 33, 34, 66, 67, 100, above the norm). Oracle: gnome-shell's
    // `StreamSlider.getIcon`, ceil(3 * volume / norm), with nought the
    // lowest level's.
    for direction in Direction::ALL {
        let [_, low, medium, high] = theme(direction);
        let shown = [0, 1, 33, 34, 66, 67, 100, 101, u8::MAX]
            .map(|level| sound::icon(direction, level, false));
        assert_eq!(
            shown,
            [low, low, low, medium, medium, high, high, high, high],
            "{direction:?}"
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn muted_is_its_own_icon_at_any_level_and_no_level_shows_it(
        level in any::<u8>(),
        output in any::<bool>(),
    ) {
        // Requirement: clarity round 3, root D1: muted and nought told
        // apart. Technique: property over every level of both directions.
        // Oracle: the icon theme's names; muted the first.
        let direction = if output { Direction::Output } else { Direction::Input };
        let names = theme(direction);
        prop_assert_eq!(sound::icon(direction, level, true), names[0]);
        let unmuted = sound::icon(direction, level, false);
        prop_assert!(names[1..].contains(&unmuted), "{}", unmuted);
        // A louder level never shows a lower third.
        let louder = sound::icon(direction, level.saturating_add(1), false);
        let rank = |name| names.iter().position(|named| *named == name);
        prop_assert!(rank(louder) >= rank(unmuted));
    }

    #[test]
    fn every_entry_has_a_name_of_its_own_kept_whatever_the_order(
        listed in proptest::collection::vec(
            (
                prop_oneof![
                    "[A-Za-z ]{1,12}",
                    proptest::sample::select(&["Mic", "Mic 2", "Mic 3", "Mic 2 2"][..])
                        .prop_map(str::to_owned),
                ],
                prop_oneof![
                    "[A-Za-z ]{0,12}",
                    proptest::sample::select(&["", "Card", "Card 2"][..]).prop_map(str::to_owned),
                ],
                any::<bool>(),
            ),
            0..8,
        ),
    ) {
        // Requirement: clarity round 3, root D1: a name tells its device
        // from the others; the coordinator's ruling on finding 5 of the
        // soundnames review: twins numbered, each keeping its number.
        // Technique: property over any list of ports on cards, built in or
        // not, a card's description empty among them, the same port on the
        // same card twice -- two of one headset -- among them, and names
        // that hold a twin's number already ("Mic 2"), listed in either
        // order. Oracle: no two names alike, each holding its port
        // first, and an entry's name the same in the list turned round.
        let identities: Vec<String> =
            (0..listed.len()).map(|place| format!("device {place}")).collect();
        let entries: Vec<Entry<'_>> = listed
            .iter()
            .zip(&identities)
            .map(|((port, card, built_in), identity)| Entry {
                identity,
                device: "Device 0",
                port: Some(port),
                card: Some(Card { description: card, built_in: *built_in }),
            })
            .collect();
        let names = sound::names(&entries);
        prop_assert_eq!(names.len(), entries.len());
        let distinct: std::collections::BTreeSet<&String> = names.iter().collect();
        prop_assert_eq!(distinct.len(), names.len(), "{:?}", names);
        for (name, (port, _, _)) in names.iter().zip(&listed) {
            prop_assert!(name.starts_with(port.as_str()), "{} {}", name, port);
        }
        let mut turned = entries.clone();
        turned.reverse();
        let mut again = sound::names(&turned);
        again.reverse();
        prop_assert_eq!(again, names);
    }
}

/// A port and card as `PipeWire` 1.4's ALSA card profiles describe them
/// (`spa/plugins/alsa/acp`: a path's description, and `Built-in Audio`
/// for a card of the form factor `internal`), and its sink or source as
/// the server describes it: the card's description and its profile's.
struct Fixture {
    /// The server's name of the device and its port: its identity.
    identity: &'static str,
    /// The device's description.
    device: &'static str,
    /// Its port's description.
    port: &'static str,
    /// Its card's description.
    card: &'static str,
    /// Whether its card is built in.
    built_in: bool,
    /// What GNOME main's gnome-shell writes: `${description} – ${origin}`.
    gnome: &'static str,
    /// What KDE's plasma-pa writes: the port alone where the direction has
    /// one device, else the device's description.
    kde: &'static str,
    /// What the desktop writes.
    atomos: &'static str,
}

/// A laptop's outputs: its own card's speakers and headphones.
const LAPTOP: [Fixture; 2] = [
    Fixture {
        identity: "alsa_output.pci-0000_00_1f.3.analog-stereo\u{1f}analog-output-speaker",
        device: "Built-in Audio Analog Stereo",
        port: "Speakers",
        card: "Built-in Audio",
        built_in: true,
        gnome: "Speakers \u{2013} Built-in Audio",
        kde: "Built-in Audio Analog Stereo",
        atomos: "Speakers",
    },
    Fixture {
        identity: "alsa_output.pci-0000_00_1f.3.analog-stereo\u{1f}analog-output-headphones",
        device: "Built-in Audio Analog Stereo",
        port: "Headphones",
        card: "Built-in Audio",
        built_in: true,
        gnome: "Headphones \u{2013} Built-in Audio",
        kde: "Built-in Audio Analog Stereo",
        atomos: "Headphones",
    },
];

/// The laptop's microphones with a USB headset's beside them.
const HEADSET: [Fixture; 3] = [
    Fixture {
        identity: "alsa_input.pci-0000_00_1f.3.analog-stereo\u{1f}analog-input-internal-mic",
        device: "Built-in Audio Analog Stereo",
        port: "Internal Microphone",
        card: "Built-in Audio",
        built_in: true,
        gnome: "Internal Microphone \u{2013} Built-in Audio",
        kde: "Built-in Audio Analog Stereo",
        atomos: "Internal Microphone",
    },
    Fixture {
        identity: "alsa_input.pci-0000_00_1f.3.analog-stereo\u{1f}analog-input-mic",
        device: "Built-in Audio Analog Stereo",
        port: "Microphone",
        card: "Built-in Audio",
        built_in: true,
        gnome: "Microphone \u{2013} Built-in Audio",
        kde: "Built-in Audio Analog Stereo",
        atomos: "Microphone \u{2013} Built-in Audio",
    },
    Fixture {
        identity: "alsa_input.usb-C-Media_USB_Headphone_Set-00.mono-fallback\u{1f}analog-input-mic",
        device: "C-Media USB Headphone Set Mono",
        port: "Microphone",
        card: "C-Media USB Headphone Set",
        built_in: false,
        gnome: "Microphone \u{2013} C-Media USB Headphone Set",
        kde: "C-Media USB Headphone Set Mono",
        atomos: "Microphone \u{2013} C-Media USB Headphone Set",
    },
];

/// Two cards of the same ports: a desktop's two USB sound cards.
const TWO_CARDS: [Fixture; 2] = [
    Fixture {
        identity: "alsa_output.usb-Burr-Brown_USB_Audio_CODEC-00.analog-stereo\u{1f}analog-output",
        device: "USB Audio CODEC Analog Stereo",
        port: "Analog Output",
        card: "USB Audio CODEC",
        built_in: false,
        gnome: "Analog Output \u{2013} USB Audio CODEC",
        kde: "USB Audio CODEC Analog Stereo",
        atomos: "Analog Output \u{2013} USB Audio CODEC",
    },
    Fixture {
        identity: "alsa_output.usb-C-Media_USB_Headphone_Set-00.analog-stereo\u{1f}analog-output",
        device: "C-Media USB Headphone Set Analog Stereo",
        port: "Analog Output",
        card: "C-Media USB Headphone Set",
        built_in: false,
        gnome: "Analog Output \u{2013} C-Media USB Headphone Set",
        kde: "C-Media USB Headphone Set Analog Stereo",
        atomos: "Analog Output \u{2013} C-Media USB Headphone Set",
    },
];

/// Two of the same headset, plugged into two USB ports: the server tells
/// them apart by the names it gives their devices alone, `.2` after the one
/// it found second, which here is the one on the lower bus path.
const TWINS: [Fixture; 2] = [
    Fixture {
        identity: "pci-0000:00:14.0-usb-0:2:1.0\u{1f}alsa_output.usb-C-Media_USB_Headphone_Set-00.analog-stereo\u{1f}analog-output",
        device: "C-Media USB Headphone Set Analog Stereo",
        port: "Analog Output",
        card: "C-Media USB Headphone Set",
        built_in: false,
        gnome: "Analog Output \u{2013} C-Media USB Headphone Set",
        kde: "C-Media USB Headphone Set Analog Stereo",
        atomos: "Analog Output \u{2013} C-Media USB Headphone Set 2",
    },
    Fixture {
        identity: "pci-0000:00:14.0-usb-0:1:1.0\u{1f}alsa_output.usb-C-Media_USB_Headphone_Set-00.analog-stereo.2\u{1f}analog-output",
        device: "C-Media USB Headphone Set Analog Stereo",
        port: "Analog Output",
        card: "C-Media USB Headphone Set",
        built_in: false,
        gnome: "Analog Output \u{2013} C-Media USB Headphone Set",
        kde: "C-Media USB Headphone Set Analog Stereo",
        atomos: "Analog Output \u{2013} C-Media USB Headphone Set",
    },
];

/// The entries of `fixtures`.
fn entries(fixtures: &[Fixture]) -> Vec<Entry<'static>> {
    fixtures
        .iter()
        .map(|fixture| Entry {
            identity: fixture.identity,
            device: fixture.device,
            port: Some(fixture.port),
            card: Some(Card {
                description: fixture.card,
                built_in: fixture.built_in,
            }),
        })
        .collect()
}

#[test]
fn three_machines_devices_are_named_by_the_table() {
    // Requirement: clarity round 3, root D1; strand C's comparison, §3.
    // Technique: decision table (a built-in card's ports, one shared with a
    // headset's, two cards' alike). Oracle: the table, which writes GNOME
    // main's form (gnome-shell's `volume.js`, `${description} –
    // ${origin}`) and KDE's rule (plasma-pa's `DeviceListItem.qml`) beside
    // the desktop's, and the departures between them: the port alone on
    // the machine's own card where GNOME adds "Built-in Audio", which no
    // person needs, and the card added where KDE writes the node's
    // description, which names a profile ("Analog Stereo") and not the
    // connector; and two of one headset numbered, where GNOME and KDE show
    // one name twice, in the order of their identities, not of the list.
    for fixtures in [&LAPTOP[..], &HEADSET[..], &TWO_CARDS[..], &TWINS[..]] {
        let named = sound::names(&entries(fixtures));
        let atomos: Vec<&str> = fixtures.iter().map(|fixture| fixture.atomos).collect();
        assert_eq!(named, atomos);
        // GNOME's is the desktop's long form, whatever the others.
        for fixture in fixtures {
            assert_eq!(
                fixture.gnome,
                format!("{} \u{2013} {}", fixture.port, fixture.card)
            );
            let kde = if fixtures.len() == 1 {
                fixture.port
            } else {
                fixture.device
            };
            assert_eq!(fixture.kde, kde);
        }
    }
    // One device of a direction: KDE's port alone, the desktop's too on
    // the machine's own card.
    let alone = sound::names(&entries(&LAPTOP[..1]));
    assert_eq!(alone, ["Speakers"]);
    // The twins listed the other way round keep their numbers.
    let mut turned = entries(&TWINS);
    turned.reverse();
    assert_eq!(sound::names(&turned), [TWINS[1].atomos, TWINS[0].atomos]);
    // A number another device's own name holds is passed over (the fix
    // round's self-review): two microphones named alike beside one a
    // person named "Microphone 2".
    let named = |identity, device| Entry {
        identity,
        device,
        port: None,
        card: None,
    };
    assert_eq!(
        sound::names(&[
            named("b", "Microphone"),
            named("a", "Microphone"),
            named("c", "Microphone 2"),
            named("d", "Microphone"),
        ]),
        ["Microphone 3", "Microphone", "Microphone 2", "Microphone 4"]
    );
}

#[test]
fn an_entry_without_a_port_or_a_card_s_words_is_named_by_its_device() {
    // Requirement: clarity round 3, root D1. Technique: partition (no port,
    // an empty port, a port without a card, a card without a description).
    // Oracle: gnome-shell, whose device without an origin is its
    // description alone; a card that says nothing leaves the port to be
    // told by its device's words, never by a dash before nothing.
    let entries = [
        Entry {
            identity: "Dummy Output",
            device: "Dummy Output",
            port: None,
            card: None,
        },
        Entry {
            identity: "Network Sink",
            device: "Network Sink",
            port: Some(""),
            card: Some(Card {
                description: "Network",
                built_in: false,
            }),
        },
        Entry {
            identity: "Virtual Sink",
            device: "Virtual Sink",
            port: Some("Analog Output"),
            card: None,
        },
        Entry {
            identity: "USB Headset Analog Stereo",
            device: "USB Headset Analog Stereo",
            port: Some("Analog Output"),
            card: Some(Card {
                description: "",
                built_in: false,
            }),
        },
    ];
    assert_eq!(
        sound::names(&entries),
        [
            "Dummy Output",
            "Network Sink",
            "Virtual Sink",
            "Analog Output \u{2013} USB Headset Analog Stereo"
        ]
    );
    assert_eq!(sound::names(&[]), Vec::<String>::new());
}

#[test]
fn a_volume_s_button_mutes_a_device_not_muted_at_any_level_and_unmutes_a_muted_one() {
    // Requirement: the coordinator's ruling on finding 4 of the soundnames
    // review: one icon, one act, one word. Technique: partition (muted,
    // not muted) with the levels whose icon is shared (nought and the
    // low third). Oracle: the button does what its label says, and the
    // icon of a device not muted is never the muted one, so the button of
    // a silent device mutes it.
    assert_eq!(Press::of(false), Press::Mute);
    assert_eq!(Press::of(true), Press::Unmute);
    for muted in [false, true] {
        let press = Press::of(muted);
        assert_eq!(press.muted(), !muted, "pressing turns the muting over");
        assert_eq!(
            press.label(),
            if muted {
                messages::UNMUTE
            } else {
                messages::MUTE
            }
        );
    }
    for direction in Direction::ALL {
        let [muted_icon, ..] = theme(direction);
        assert_ne!(sound::icon(direction, 0, false), muted_icon);
    }
}

#[test]
fn unmuting_raises_a_silent_device_to_a_quarter_and_nothing_else_moves_a_level() {
    // Requirement: the self-review of the soundnames fix round: unmuting
    // is one act on both surfaces, the quick settings' (through the
    // settings daemon) and the Sound page's, as muting is. Technique:
    // boundary values of the level (nought, one, the norm) for both acts.
    // Oracle: gnome-shell's `icon-clicked`, which raises a device it
    // unmutes silent to `UNMUTE_DEFAULT_VOLUME`, a quarter.
    for muted in [false, true] {
        assert_eq!(Press::to(muted).muted(), muted, "the act leaves it so");
    }
    assert_eq!(Press::Unmute.raised(0), Some(sound::RAISED));
    assert_eq!(sound::RAISED, 25);
    for level in [1, 25, 100] {
        assert_eq!(Press::Unmute.raised(level), None, "{level}");
    }
    for level in [0, 1, 100] {
        assert_eq!(Press::Mute.raised(level), None, "{level}");
    }
}

#[test]
fn each_direction_s_device_noun_is_the_same_word_with_and_without_its_key() {
    // Requirement: clarity round 3, root D1: one thing, one noun.
    // Technique: every direction. Oracle: the noun with its access key
    // read without the key's underscore.
    for direction in Direction::ALL {
        assert_eq!(
            direction.device_keyed().identifier.replace('_', ""),
            direction.device().identifier
        );
    }
    assert_eq!(Direction::Output.device(), messages::OUTPUT_DEVICE);
    assert_eq!(Direction::Input.device(), messages::INPUT_DEVICE);
    // Every placeholder is explained to translators, and only those.
    for message in messages::ALL {
        assert_eq!(
            messages::note(message).is_some(),
            message.identifier.contains("%s"),
            "{}",
            message.identifier
        );
    }
}
