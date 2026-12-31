// SPDX-License-Identifier: Apache-2.0

//! The microphone a recording captures from: the sources offered, in one
//! order whatever order the sound server lists them in, and the chosen one
//! captured where it is connected, the default where it is not.

use atomos_gettext::Message;
use atomos_microphones::choice::{
    Capture, Item, Listing, Source, Unavailable, capture, items, labels, missing, offered,
    unavailable,
};
use proptest::prelude::*;

/// The sources of a laptop with a headset plugged in, each by the name the
/// desktop shows it by: the default is the laptop's own array of two
/// microphones, the headset's is mono, and the speakers' monitor records
/// what the machine plays.
const SOURCES: [Source<'static>; 3] = [
    Source {
        name: "alsa_output.pci-0000_00_1f.3.analog-stereo.monitor",
        label: "Monitor of Built-in Audio",
        channels: Some(2),
        default: false,
        monitor: true,
    },
    Source {
        name: "alsa_input.usb-headset.mono-fallback",
        label: "Microphone \u{2013} USB Headset",
        channels: Some(1),
        default: false,
        monitor: false,
    },
    Source {
        name: "alsa_input.pci-0000_00_1f.3.analog-stereo",
        label: "Internal Microphone",
        channels: Some(2),
        default: true,
        monitor: false,
    },
];

#[test]
fn a_monitor_is_no_microphone_and_the_rest_are_ordered() {
    let names: Vec<&str> = offered(&SOURCES)
        .iter()
        .map(|source| source.label)
        .collect();
    assert_eq!(
        names,
        ["Internal Microphone", "Microphone \u{2013} USB Headset"]
    );
    assert_eq!(offered(&[]), Vec::new());
}

/// Verifies: R23.4. Technique: partition. Oracle: specification (the one
/// order of names, decision 0205: numbers by value, accents after the
/// letters).
#[test]
fn the_microphones_are_offered_in_the_desktops_one_order_of_names() {
    let source = |name: &'static str, label: &'static str| Source {
        name,
        label,
        channels: None,
        default: false,
        monitor: false,
    };
    let sources = [
        source("c", "Microphone 10"),
        source("b", "Microphone 2"),
        source("e", "\u{C9}couteurs"),
        source("d", "ecouteurs"),
        source("a", "Microphone 2"),
    ];
    let offered: Vec<(&str, &str)> = offered(&sources)
        .iter()
        .map(|source| (source.label, source.name))
        .collect();
    assert_eq!(
        offered,
        [
            ("ecouteurs", "d"),
            ("\u{C9}couteurs", "e"),
            ("Microphone 2", "a"),
            ("Microphone 2", "b"),
            ("Microphone 10", "c"),
        ]
    );
}

#[test]
fn the_default_is_captured_with_its_channels() {
    assert_eq!(
        capture("", Some(&SOURCES)),
        Capture {
            device: None,
            channels: Some(2),
            missing: false
        }
    );
    // A sound server that names no default, or none at all.
    assert_eq!(
        capture("", Some(&SOURCES[..2])),
        Capture {
            device: None,
            channels: None,
            missing: false
        }
    );
    assert_eq!(capture("", Some(&[])).channels, None);
}

#[test]
fn a_chosen_microphone_is_captured_where_it_is_connected() {
    assert_eq!(
        capture("alsa_input.usb-headset.mono-fallback", Some(&SOURCES)),
        Capture {
            device: Some("alsa_input.usb-headset.mono-fallback"),
            channels: Some(1),
            missing: false
        }
    );
    // Unplugged since it was chosen: the default, and the fall back said.
    assert_eq!(
        capture("alsa_input.usb-yeti.analog-stereo", Some(&SOURCES)),
        Capture {
            device: None,
            channels: Some(2),
            missing: true
        }
    );
}

#[test]
fn a_monitor_chosen_is_not_captured() {
    // Named in the settings by hand: the default, and the fall back said.
    assert_eq!(
        capture(
            "alsa_output.pci-0000_00_1f.3.analog-stereo.monitor",
            Some(&SOURCES)
        ),
        Capture {
            device: None,
            channels: Some(2),
            missing: true
        }
    );
}

#[test]
fn before_the_sources_are_read_the_chosen_one_is_asked_for() {
    assert_eq!(
        capture("alsa_input.usb-headset.mono-fallback", None),
        Capture {
            device: Some("alsa_input.usb-headset.mono-fallback"),
            channels: None,
            missing: false
        }
    );
    assert_eq!(
        capture("", None),
        Capture {
            device: None,
            channels: None,
            missing: false
        }
    );
}

#[test]
fn a_recording_needs_a_microphone_and_a_sound_server_to_list_it() {
    assert_eq!(unavailable(Listing::Listed(&SOURCES)), None);
    // A headset alone, the laptop's own array gone.
    assert_eq!(unavailable(Listing::Listed(&SOURCES[1..2])), None);
    // A sound card with outputs and no input: the speakers' monitor alone.
    assert_eq!(
        unavailable(Listing::Listed(&SOURCES[..1])),
        Some(Unavailable::NoMicrophone)
    );
    // No sound card at all.
    assert_eq!(
        unavailable(Listing::Listed(&[])),
        Some(Unavailable::NoMicrophone)
    );
    // No sound server answered.
    assert_eq!(
        unavailable(Listing::Unlistable),
        Some(Unavailable::NoSoundServer)
    );
    // Not read yet: nothing says there is none.
    assert_eq!(unavailable(Listing::Pending), None);
    // A device that cannot be read came: the sources read before it stand,
    // a microphone among them recorded from; where none is, or none was
    // read, the reason is that device, not the server (the norms round 26,
    // finding 1).
    assert_eq!(unavailable(Listing::Unreadable(&SOURCES)), None);
    assert_eq!(
        unavailable(Listing::Unreadable(&SOURCES[..1])),
        Some(Unavailable::UnreadableDevice)
    );
    assert_eq!(
        unavailable(Listing::Unreadable(&[])),
        Some(Unavailable::UnreadableDevice)
    );
}

/// `message` as the apps' German catalogues say it.
fn german(message: Message) -> String {
    match message.identifier {
        "Default Microphone" => "Standardmikrofon",
        "%s (not connected)" => "%s (nicht verbunden)",
        "\"%s\" is not connected: recording from the default microphone" => {
            "\u{bb}%s\u{ab} ist nicht verbunden: Aufnahme mit dem Standardmikrofon"
        }
        other => other,
    }
    .to_owned()
}

#[test]
fn the_preferences_offer_the_default_the_sources_and_the_chosen_one_gone() {
    // Requirement: clarity round 4, K6: the Camera and the Sound Recorder
    // offer and name their microphones alike. Technique: partition (the
    // default chosen, a source connected, one gone). Oracle: the desktop's
    // one name of the default, its form of one not connected, and each
    // source by the name the desktop shows it by, in English and German.
    let (listed, place) = items("", "", &SOURCES);
    assert_eq!(place, 0);
    assert_eq!(
        listed,
        [
            Item::Default,
            Item::Offered(SOURCES[2]),
            Item::Offered(SOURCES[1])
        ]
    );
    let english = |message: Message| message.identifier.to_owned();
    assert_eq!(
        labels(&listed, english),
        [
            "Default Microphone",
            "Internal Microphone",
            "Microphone \u{2013} USB Headset"
        ]
    );
    let (listed, place) = items(SOURCES[1].name, SOURCES[1].label, &SOURCES);
    assert_eq!((listed.len(), place), (3, 2));
    assert_eq!(listed[place].name(), SOURCES[1].name);
    // A microphone chosen and since unplugged: last, said so.
    let (listed, place) = items("alsa_input.gone", "Yeti Stereo Microphone", &SOURCES[..1]);
    assert_eq!(
        listed,
        [
            Item::Default,
            Item::Gone {
                name: "alsa_input.gone",
                description: "Yeti Stereo Microphone"
            }
        ]
    );
    assert_eq!(place, 1);
    assert_eq!((listed[0].name(), listed[0].description()), ("", ""));
    assert_eq!(listed[1].description(), "Yeti Stereo Microphone");
    assert_eq!(
        labels(&listed, english),
        [
            "Default Microphone",
            "Yeti Stereo Microphone (not connected)"
        ]
    );
    assert_eq!(
        labels(&listed, german),
        [
            "Standardmikrofon",
            "Yeti Stereo Microphone (nicht verbunden)"
        ]
    );
    assert_eq!(
        missing("Yeti Stereo Microphone", german),
        "\u{bb}Yeti Stereo Microphone\u{ab} ist nicht verbunden: Aufnahme mit dem Standardmikrofon"
    );
    assert_eq!(
        missing("Yeti Stereo Microphone", english),
        "\"Yeti Stereo Microphone\" is not connected: recording from the default microphone"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_recording_is_unavailable_exactly_where_no_microphone_is_offered(
        sources in proptest::sample::subsequence(SOURCES.to_vec(), 0..=SOURCES.len())
            .prop_shuffle(),
    ) {
        prop_assert_eq!(
            unavailable(Listing::Listed(&sources)).is_some(),
            offered(&sources).is_empty()
        );
        prop_assert_eq!(
            unavailable(Listing::Unreadable(&sources)).is_some(),
            offered(&sources).is_empty()
        );
    }

    #[test]
    fn the_sources_decide_alike_in_every_order(
        order in Just(SOURCES.to_vec()).prop_shuffle(),
        chosen in prop_oneof![
            Just(""),
            Just("alsa_input.usb-headset.mono-fallback"),
            Just("alsa_input.pci-0000_00_1f.3.analog-stereo"),
            Just("gone"),
        ],
    ) {
        prop_assert_eq!(offered(&order), offered(&SOURCES));
        prop_assert_eq!(capture(chosen, Some(&order)), capture(chosen, Some(&SOURCES)));
        prop_assert_eq!(
            unavailable(Listing::Listed(&order)),
            unavailable(Listing::Listed(&SOURCES))
        );
    }
}
