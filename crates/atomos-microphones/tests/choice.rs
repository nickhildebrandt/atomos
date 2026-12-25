// SPDX-License-Identifier: Apache-2.0

//! The microphone a recording captures from: the sources offered, in one
//! order whatever order the sound server lists them in, and the chosen one
//! captured where it is connected, the default where it is not.

use atomos_microphones::choice::{
    Capture, Listing, Source, Unavailable, capture, offered, unavailable,
};
use proptest::prelude::*;

/// The sources of a laptop with a headset plugged in: the default is the
/// laptop's own array of two microphones, the headset's is mono, and the
/// speakers' monitor records what the machine plays.
const SOURCES: [Source<'static>; 3] = [
    Source {
        name: "alsa_output.pci-0000_00_1f.3.analog-stereo.monitor",
        description: "Monitor of Built-in Audio",
        channels: Some(2),
        default: false,
        monitor: true,
    },
    Source {
        name: "alsa_input.usb-headset.mono-fallback",
        description: "USB Headset",
        channels: Some(1),
        default: false,
        monitor: false,
    },
    Source {
        name: "alsa_input.pci-0000_00_1f.3.analog-stereo",
        description: "Built-in Audio",
        channels: Some(2),
        default: true,
        monitor: false,
    },
];

#[test]
fn a_monitor_is_no_microphone_and_the_rest_are_ordered() {
    let names: Vec<&str> = offered(&SOURCES)
        .iter()
        .map(|source| source.description)
        .collect();
    assert_eq!(names, ["Built-in Audio", "USB Headset"]);
    assert_eq!(offered(&[]), Vec::new());
}

/// Verifies: R23.4. Technique: partition. Oracle: specification (the one
/// order of names, decision 0205: numbers by value, accents after the
/// letters).
#[test]
fn the_microphones_are_offered_in_the_desktops_one_order_of_names() {
    let source = |name: &'static str, description: &'static str| Source {
        name,
        description,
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
        .map(|source| (source.description, source.name))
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
