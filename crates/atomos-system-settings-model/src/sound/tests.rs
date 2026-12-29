// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound page's model: what it shows of the server's word, and what
//! each of a person's changes asks of the server.

use atomos_pulseaudio::cards::{Card, CardPort, Profile};
use atomos_pulseaudio::channels::Position;
use atomos_pulseaudio::streams::Stream;
use atomos_pulseaudio::{Availability, Defaults, Device, Direction, NORM, Port, Request};
use proptest::prelude::*;

use super::{
    Devices, Lean, TEST_PEAK, TEST_RATE, actions, all, choices, chosen, leaned, levels, messages,
    muted, profile, profiles, slider_name, speakers, stream_mute, stream_volume, test_sound, view,
    volume,
};
use crate::text::Text;
use crate::view::{Entry, Header, Kind};

/// A device of two channels, the second at half the first's level.
fn device(name: &str, level: u32, muted: bool, monitor: bool) -> Device {
    Device {
        name: name.to_owned(),
        description: format!("{name} described"),
        volumes: vec![level, level / 2],
        positions: vec![Position::FRONT_LEFT, Position::FRONT_RIGHT],
        muted,
        monitor,
        card: None,
        ports: Vec::new(),
        port: None,
        form_factor: None,
    }
}

/// A port named `name`, available as `available` says.
fn port(name: &str, available: Availability) -> Port {
    Port {
        name: name.to_owned(),
        description: format!("{name} described"),
        available,
    }
}

/// A profile named `name`, with `outputs` and `inputs`, available or not.
fn profile_of(name: &str, outputs: u32, inputs: u32, available: bool) -> Profile {
    Profile {
        name: name.to_owned(),
        description: format!("{name} described"),
        outputs,
        inputs,
        priority: 1,
        available,
    }
}

/// A stream of `index`, named `name`, of a client of a person's.
fn stream(index: u32, name: Option<&str>) -> Stream {
    Stream {
        index,
        client: 3,
        name: name.map(str::to_owned),
        role: None,
        volumes: vec![NORM / 2, NORM / 4],
        muted: false,
        settable: true,
    }
}

/// A laptop's sound: speakers and headphones on one sink of a card of
/// three profiles, a microphone and the sink's monitor.
#[test]
fn the_volume_s_button_mutes_or_unmutes_and_raises_a_silent_device_it_unmutes() {
    // Requirement: the desktop's one act of a volume's button (the
    // coordinator's ruling on finding 4 of the soundnames review; the fix
    // round's self-review): the Sound page unmutes as the quick settings
    // do. Technique: partition (mute, unmute a heard device, unmute a
    // silent one, a device not listed). Oracle: gnome-shell's
    // `icon-clicked`, a silent device unmuted at a quarter, as the
    // settings daemon asks it.
    let devices = Devices {
        outputs: vec![device("speakers", NORM, true, false)],
        inputs: vec![device("microphone", 0, true, false)],
        ..Devices::default()
    };
    assert_eq!(
        muted(&devices, Direction::Output, "speakers", true),
        [Request::Mute(
            Direction::Output,
            String::from("speakers"),
            true
        )]
    );
    assert_eq!(
        muted(&devices, Direction::Output, "speakers", false),
        [Request::Mute(
            Direction::Output,
            String::from("speakers"),
            false
        )]
    );
    let raised = muted(&devices, Direction::Input, "microphone", false);
    assert_eq!(
        raised,
        volume(
            &devices,
            Direction::Input,
            "microphone",
            atomos_device_presentation::sound::RAISED
        )
    );
    assert_eq!(
        raised.first(),
        Some(&Request::Mute(
            Direction::Input,
            String::from("microphone"),
            false
        ))
    );
    assert_eq!(
        muted(&devices, Direction::Input, "microphone", true),
        [Request::Mute(
            Direction::Input,
            String::from("microphone"),
            true
        )]
    );
}

fn laptop() -> Devices {
    let mut speakers = device("analog", NORM, false, false);
    speakers.card = Some(1);
    speakers.ports = vec![
        port("speaker", Availability::Unknown),
        port("headphones", Availability::Yes),
        port("line", Availability::No),
    ];
    speakers.port = Some(String::from("speaker"));
    Devices {
        defaults: Defaults {
            output: Some(String::from("analog")),
            input: Some(String::from("microphone")),
        },
        outputs: vec![speakers],
        inputs: vec![
            device("analog.monitor", NORM, false, true),
            device("microphone", NORM / 2, false, false),
        ],
        cards: vec![Card {
            index: 1,
            name: String::from("card"),
            description: String::from("Built-in Audio"),
            form_factor: Some(String::from("internal")),
            bus_path: None,
            profiles: vec![
                profile_of("duplex", 1, 1, true),
                profile_of("output", 1, 0, true),
                profile_of("hdmi", 1, 0, false),
                profile_of("off", 0, 0, true),
            ],
            active: Some(String::from("duplex")),
            ports: vec![CardPort {
                name: String::from("speaker"),
                profiles: vec![
                    String::from("duplex"),
                    String::from("output"),
                    String::from("hdmi"),
                ],
            }],
        }],
        playbacks: Vec::new(),
        recordings: Vec::new(),
        client: None,
    }
}

#[test]
fn the_default_devices_are_chosen_with_their_volumes() {
    // Requirement: M22.75, the output and input shown as the server's
    // defaults, with their volumes. Technique: partition (a muted output,
    // an unmuted input, a monitor among the inputs).
    let shown = view(&Devices {
        defaults: Defaults {
            output: Some(String::from("headphones")),
            input: Some(String::from("microphone")),
        },
        outputs: vec![
            device("speakers", NORM, false, false),
            device("headphones", NORM / 4, true, false),
        ],
        inputs: vec![
            device("speakers.monitor", NORM, false, true),
            device("microphone", NORM / 2, false, false),
        ],
        ..Devices::default()
    });
    assert_eq!(
        shown.row("output", "device").map(|row| row.kind.clone()),
        Some(Kind::Choices {
            action: actions::OUTPUT,
            entries: vec![
                Entry {
                    name: String::from("speakers"),
                    label: "speakers described".to_owned(),
                },
                Entry {
                    name: String::from("headphones"),
                    label: "headphones described".to_owned(),
                },
            ],
            active: String::from("headphones"),
        })
    );
    assert_eq!(
        shown.row("output", "volume").map(|row| row.kind.clone()),
        Some(Kind::Volume {
            action: actions::OUTPUT_VOLUME,
            mute: actions::OUTPUT_MUTE,
            target: String::from("headphones"),
            level: 0,
            muted: true,
        })
    );
    assert_eq!(
        shown.row("output", "volume").and_then(|row| row.icon),
        Some("audio-volume-muted-symbolic")
    );
    let Some(Kind::Choices { entries, .. }) =
        shown.row("input", "device").map(|row| row.kind.clone())
    else {
        panic!("no input device");
    };
    assert_eq!(entries.len(), 1, "the monitor is no input");
    assert_eq!(
        shown.row("input", "volume").map(|row| row.kind.clone()),
        Some(Kind::Volume {
            action: actions::INPUT_VOLUME,
            mute: actions::INPUT_MUTE,
            target: String::from("microphone"),
            level: 50,
            muted: false,
        })
    );
    assert_eq!(
        shown.row("input", "volume").and_then(|row| row.icon),
        Some("microphone-sensitivity-medium-symbolic")
    );
    assert_eq!(shown.groups[0].title, Some(Text::of(messages::OUTPUT)));
    assert_eq!(shown.groups[1].title, Some(Text::of(messages::INPUT)));
    // The output's title carries its meter and the test's button, the
    // input's its meter.
    assert_eq!(
        shown.groups[0].header,
        [
            Header::Meter("output"),
            Header::Button {
                label: messages::TEST,
                action: actions::TEST,
                target: String::from("headphones"),
            },
        ]
    );
    assert_eq!(shown.groups[1].header, [Header::Meter("input")]);
    assert_eq!(super::meter(Direction::Input), "input");
    // Two front channels: a balance, no fade, no subwoofer; no card: no
    // configuration.
    assert!(shown.row("output", "balance").is_some());
    assert!(shown.row("output", "fade").is_none());
    assert!(shown.row("output", "subwoofer").is_none());
    assert!(shown.row("output", "profile").is_none());
}

#[test]
fn without_a_default_the_first_device_is_shown() {
    let shown = view(&Devices {
        defaults: Defaults {
            output: Some(String::from("gone")),
            input: None,
        },
        outputs: vec![device("speakers", NORM, false, false)],
        inputs: vec![device("microphone", NORM, false, false)],
        ..Devices::default()
    });
    assert!(matches!(
        shown.row("output", "device").map(|row| row.kind.clone()),
        Some(Kind::Choices { active, .. }) if active == "speakers"
    ));
    assert!(matches!(
        shown.row("input", "volume").map(|row| row.kind.clone()),
        Some(Kind::Volume { target, .. }) if target == "microphone"
    ));
}

#[test]
fn a_direction_without_a_device_says_so() {
    let shown = view(&Devices {
        inputs: vec![device("speakers.monitor", NORM, false, true)],
        ..Devices::default()
    });
    let output = shown
        .row("output", "none")
        .unwrap_or_else(|| panic!("no row"));
    assert_eq!(output.title, Text::of(messages::OUTPUT_NONE_TITLE));
    assert_eq!(
        output.kind,
        Kind::Value(Some(Text::of(messages::OUTPUT_NONE)))
    );
    assert_eq!(
        shown.row("input", "none").map(|row| row.kind.clone()),
        Some(Kind::Value(Some(Text::of(messages::INPUT_NONE))))
    );
    // No device, no meter.
    assert_eq!(shown.groups[0].header, []);
    assert_eq!(shown.groups[1].header, []);
}

#[test]
fn every_message_is_listed_once() {
    let listed = all();
    // Twenty-eight of the page and the speakers' twelve names, the
    // subwoofer's one of them already.
    assert_eq!(listed.len(), 39);
    for message in &listed {
        assert_eq!(
            listed.iter().filter(|other| *other == message).count(),
            1,
            "{message:?}"
        );
    }
}

#[test]
fn a_volume_unmutes_first_and_keeps_the_balance() {
    let devices = Devices {
        outputs: vec![device("speakers", NORM, true, false)],
        inputs: vec![device("microphone", NORM, false, false)],
        ..Devices::default()
    };
    assert_eq!(
        volume(&devices, Direction::Output, "speakers", 50),
        vec![
            Request::Mute(Direction::Output, String::from("speakers"), false),
            Request::Volume(
                Direction::Output,
                String::from("speakers"),
                vec![NORM / 2, NORM / 4]
            ),
        ]
    );
    assert_eq!(
        volume(&devices, Direction::Input, "microphone", 100),
        vec![Request::Volume(
            Direction::Input,
            String::from("microphone"),
            vec![NORM, NORM / 2]
        )]
    );
    assert_eq!(
        volume(&devices, Direction::Input, "gone", 100),
        vec![Request::Volume(
            Direction::Input,
            String::from("gone"),
            vec![NORM]
        )]
    );
}

#[test]
fn a_device_s_usable_ports_are_entries_of_their_own() {
    // Requirement: M22.137, ports. Technique: partition (a port of unknown
    // availability, one plugged in, one unplugged; a device of one port,
    // of none). Oracle: upstream's device row, which lists a card's ports
    // and hides one unplugged, each named as the desktop names a device
    // (`atomos_device_presentation::sound::names`): a port of the
    // machine's own card alone, a device without a card by its own words.
    let mut devices = laptop();
    let mut single = device("hdmi", NORM, false, false);
    single.ports = vec![
        port("hdmi-out", Availability::Yes),
        port("hdmi-off", Availability::No),
    ];
    devices.outputs.push(single);
    let listed: Vec<(String, String)> = choices(&devices, Direction::Output)
        .into_iter()
        .map(|choice| (choice.key, choice.label))
        .collect();
    assert_eq!(
        listed,
        [
            (
                String::from("analog\u{1f}speaker"),
                String::from("speaker described")
            ),
            (
                String::from("analog\u{1f}headphones"),
                String::from("headphones described")
            ),
            (String::from("hdmi"), String::from("hdmi described")),
        ]
    );
    // The active entry is the active port's.
    let shown = view(&devices);
    assert!(matches!(
        shown.row("output", "device").map(|row| row.kind.clone()),
        Some(Kind::Choices { active, .. }) if active == "analog\u{1f}speaker"
    ));
    // A device still on a port just unplugged shows that port, an entry
    // while it is in use.
    devices.outputs[0].port = Some(String::from("line"));
    assert!(matches!(
        view(&devices).row("output", "device").map(|row| row.kind.clone()),
        Some(Kind::Choices { active, entries, .. })
            if active == "analog\u{1f}line" && entries.len() == 4
    ));
    // A device whose active port is none of its ports shows its first.
    devices.outputs[0].port = Some(String::from("spdif"));
    assert!(matches!(
        view(&devices).row("output", "device").map(|row| row.kind.clone()),
        Some(Kind::Choices { active, .. }) if active == "analog\u{1f}speaker"
    ));
}

#[test]
fn choosing_an_entry_asks_its_port_and_then_its_device() {
    let mut devices = laptop();
    devices.outputs.push(device("hdmi", NORM, false, false));
    // The headphones of the default: the port alone.
    assert_eq!(
        chosen(&devices, Direction::Output, "analog\u{1f}headphones"),
        [Request::Port(
            Direction::Output,
            String::from("analog"),
            String::from("headphones")
        )]
    );
    // The active entry: nothing.
    assert_eq!(
        chosen(&devices, Direction::Output, "analog\u{1f}speaker"),
        []
    );
    // Another device: the default.
    assert_eq!(
        chosen(&devices, Direction::Output, "hdmi"),
        [Request::Default(Direction::Output, String::from("hdmi"))]
    );
    // A port of a device that is not the default: the port, then the
    // default.
    devices.defaults.output = Some(String::from("hdmi"));
    assert_eq!(
        chosen(&devices, Direction::Output, "analog\u{1f}headphones"),
        [
            Request::Port(
                Direction::Output,
                String::from("analog"),
                String::from("headphones")
            ),
            Request::Default(Direction::Output, String::from("analog")),
        ]
    );
    // An entry the page does not list, a monitor among them.
    assert_eq!(chosen(&devices, Direction::Output, "gone"), []);
    assert_eq!(chosen(&devices, Direction::Input, "analog.monitor"), []);
    devices.defaults.input = None;
    assert_eq!(
        chosen(&devices, Direction::Input, "microphone"),
        [Request::Default(
            Direction::Input,
            String::from("microphone")
        )]
    );
}

#[test]
fn the_configuration_offers_the_available_profiles_of_the_device_s_port() {
    // Requirement: M22.137, profiles. Technique: partition (a profile
    // holding the port and available, one not available, one not holding
    // the port; a port the card does not list; no card). Oracle:
    // upstream's profile row, offered where there are two or more.
    let mut devices = laptop();
    let shown = view(&devices);
    assert_eq!(
        shown.row("output", "profile").map(|row| row.kind.clone()),
        Some(Kind::Choices {
            action: actions::OUTPUT_PROFILE,
            entries: vec![
                Entry {
                    name: String::from("duplex"),
                    label: String::from("duplex described"),
                },
                Entry {
                    name: String::from("output"),
                    label: String::from("output described"),
                },
            ],
            active: String::from("duplex"),
        })
    );
    assert_eq!(
        profile(&devices, Direction::Output, "output"),
        Some(Request::Profile(1, String::from("output")))
    );
    // The active one, one not available, one not offered: nothing.
    for name in ["duplex", "hdmi", "off"] {
        assert_eq!(profile(&devices, Direction::Output, name), None, "{name}");
    }
    // A port the card does not list: the profiles with an output.
    devices.outputs[0].port = Some(String::from("headphones"));
    let names = |devices: &Devices, direction| -> Vec<String> {
        devices.shown(direction).map_or_else(Vec::new, |shown| {
            profiles(devices, shown, direction)
                .into_iter()
                .map(|profile| profile.name.clone())
                .collect()
        })
    };
    assert_eq!(names(&devices, Direction::Output), ["duplex", "output"]);
    // An input of the card: the profiles with an input -- one, so no row.
    devices.inputs[1].card = Some(1);
    assert_eq!(names(&devices, Direction::Input), ["duplex"]);
    assert!(view(&devices).row("input", "profile").is_none());
    // A card without an active profile shows none chosen.
    devices.cards[0].active = None;
    assert!(matches!(
        view(&devices).row("output", "profile").map(|row| row.kind.clone()),
        Some(Kind::Choices { active, .. }) if active.is_empty()
    ));
    // A device of no card, or of a card the server does not list.
    devices.outputs[0].card = Some(9);
    assert_eq!(names(&devices, Direction::Output), Vec::<String>::new());
    assert_eq!(profile(&devices, Direction::Output, "output"), None);
    assert_eq!(profile(&Devices::default(), Direction::Output, "x"), None);
}

#[test]
fn an_output_s_sliders_are_those_its_channels_have() {
    // Requirement: M22.137, balance, fade and subwoofer. Technique:
    // partition (stereo, mono, 5.1). Oracle: upstream's rows, shown where
    // the channel map can balance, fade, and has a subwoofer.
    let mut surround = device("surround", NORM, false, false);
    surround.positions = vec![
        Position::FRONT_LEFT,
        Position::FRONT_RIGHT,
        Position::FRONT_CENTRE,
        Position::LFE,
        Position::REAR_LEFT,
        Position::REAR_RIGHT,
    ];
    surround.volumes = vec![NORM, NORM / 2, NORM, NORM / 4, NORM, NORM];
    let devices = Devices {
        outputs: vec![surround],
        ..Devices::default()
    };
    let shown = view(&devices);
    assert_eq!(
        shown.row("output", "balance").map(|row| row.kind.clone()),
        Some(Kind::Slider {
            action: actions::BALANCE,
            target: String::from("surround"),
            value: -250,
            lower: -1000,
        })
    );
    assert_eq!(
        shown.row("output", "fade").map(|row| row.kind.clone()),
        Some(Kind::Slider {
            action: actions::FADE,
            target: String::from("surround"),
            value: -167,
            lower: -1000,
        })
    );
    assert_eq!(
        shown.row("output", "subwoofer").map(|row| row.kind.clone()),
        Some(Kind::Slider {
            action: actions::SUBWOOFER,
            target: String::from("surround"),
            value: 250,
            lower: 0,
        })
    );
    // A mono output has none; an input never.
    let mut mono = device("mono", NORM, false, false);
    mono.positions = vec![Position::MONO];
    mono.volumes = vec![NORM];
    let shown = view(&Devices {
        outputs: vec![mono],
        inputs: vec![device("microphone", NORM, false, false)],
        ..Devices::default()
    });
    for key in ["balance", "fade", "subwoofer"] {
        assert!(shown.row("output", key).is_none(), "{key}");
        assert!(shown.row("input", key).is_none(), "{key}");
    }
}

#[test]
fn a_slider_moved_asks_the_output_s_volumes_leaned() {
    let mut surround = device("surround", NORM, false, false);
    surround.positions = vec![
        Position::FRONT_LEFT,
        Position::FRONT_RIGHT,
        Position::LFE,
        Position::REAR_LEFT,
        Position::REAR_RIGHT,
    ];
    surround.volumes = vec![NORM; 5];
    let devices = Devices {
        outputs: vec![surround],
        ..Devices::default()
    };
    let asked = |lean, value| leaned(&devices, lean, "surround", value);
    let volumes = |volumes: Vec<u32>| {
        Some(Request::Volume(
            Direction::Output,
            String::from("surround"),
            volumes,
        ))
    };
    assert_eq!(
        asked(Lean::Balance, 0.5),
        volumes(vec![NORM / 2, NORM, NORM, NORM / 2, NORM])
    );
    assert_eq!(
        asked(Lean::Fade, -0.5),
        volumes(vec![NORM / 2, NORM / 2, NORM, NORM, NORM])
    );
    assert_eq!(
        asked(Lean::Subwoofer, 0.25),
        volumes(vec![NORM, NORM, NORM / 4, NORM, NORM])
    );
    // A level out of range or not a number is held to nought and one.
    assert_eq!(asked(Lean::Subwoofer, 3.0), volumes(vec![NORM; 5]));
    assert_eq!(
        asked(Lean::Subwoofer, f64::NAN),
        volumes(vec![NORM, NORM, 0, NORM, NORM])
    );
    assert_eq!(leaned(&devices, Lean::Balance, "gone", 0.0), None);
}

#[test]
fn the_applications_volumes_are_listed_by_name_and_set_by_index() {
    // Requirement: M22.137, the applications' volumes. Technique:
    // partition (the page's own stream, an event's, one without a name,
    // one whose volume cannot be set, a person's, a volume control's that
    // is not the page's). Oracle: upstream's filter_stream and
    // sort_stream, but for the page's own streams, known by the index the
    // server gave the page's client, never by the application.id a
    // program gives itself.
    let mut event = stream(5, Some("Bell"));
    event.role = Some(String::from("event"));
    let mut fixed = stream(6, Some("Fixed"));
    fixed.settable = false;
    let mut muted = stream(3, Some("browser"));
    muted.muted = true;
    // The page's own streams, of its client, 12.
    let own = |index| Stream {
        client: 12,
        ..stream(index, Some("Peak detect"))
    };
    let devices = Devices {
        playbacks: vec![
            stream(1, Some("Player")),
            own(2),
            muted,
            event,
            fixed,
            stream(7, None),
            // The player's index again: listed once.
            stream(1, Some("Again")),
        ],
        recordings: vec![
            own(8),
            stream(9, Some("Recorder")),
            stream(10, Some("Pavucontrol")),
        ],
        client: Some(12),
        ..Devices::default()
    };
    let shown = levels(&devices);
    assert_eq!(shown.title, Some(Text::of(messages::LEVELS)));
    let rows: Vec<(String, String)> = shown
        .rows
        .iter()
        .map(|row| (row.key.clone(), row.title.to_string()))
        .collect();
    assert_eq!(
        rows,
        [
            (String::from("playback-3"), String::from("browser")),
            (String::from("playback-1"), String::from("Player")),
            (String::from("recording-10"), String::from("Pavucontrol")),
            (String::from("recording-9"), String::from("Recorder")),
        ]
    );
    // The page's own streams known by their client's index alone: of
    // another client, the same streams are a person's.
    let mut foreign = devices.clone();
    foreign.client = Some(13);
    let keys: Vec<String> = levels(&foreign)
        .rows
        .iter()
        .map(|row| row.key.clone())
        .collect();
    assert!(keys.contains(&String::from("recording-8")), "{keys:?}");
    assert!(keys.contains(&String::from("playback-2")), "{keys:?}");
    assert_eq!(
        shown.rows[0].kind,
        Kind::Volume {
            action: actions::PLAYBACK_VOLUME,
            mute: actions::PLAYBACK_MUTE,
            target: String::from("3"),
            level: 0,
            muted: true,
        }
    );
    assert_eq!(
        shown.rows[3].icon,
        Some("microphone-sensitivity-medium-symbolic")
    );
    // A muted stream is unmuted first; another set at once; a stream not
    // listed, or a target that is no index, asks nothing.
    assert_eq!(
        stream_volume(&devices, Direction::Output, "3", 100),
        [
            Request::StreamMute(Direction::Output, 3, false),
            Request::StreamVolume(Direction::Output, 3, vec![NORM, NORM / 2]),
        ]
    );
    assert_eq!(
        stream_volume(&devices, Direction::Input, "9", 25),
        [Request::StreamVolume(
            Direction::Input,
            9,
            vec![NORM / 4, NORM / 8]
        )]
    );
    assert_eq!(stream_volume(&devices, Direction::Input, "1", 25), []);
    assert_eq!(stream_volume(&devices, Direction::Output, "x", 25), []);
    assert_eq!(
        stream_mute(&devices, Direction::Output, "1", true),
        Some(Request::StreamMute(Direction::Output, 1, true))
    );
    assert_eq!(stream_mute(&devices, Direction::Output, "8", true), None);
    // Nothing plays: a row says so.
    let silent = levels(&Devices::default());
    assert_eq!(silent.rows.len(), 1);
    assert_eq!(silent.rows[0].title, Text::of(messages::NOTHING_PLAYS));
}

#[test]
fn the_test_offers_each_speaker_of_the_output_in_its_place() {
    // Oracle: upstream's wheel, a mono channel in the centre's place
    // unless the device has a front centre too.
    let mut surround = device("surround", NORM, false, false);
    surround.positions = vec![
        Position::REAR_RIGHT,
        Position::FRONT_LEFT,
        Position::FRONT_RIGHT,
        Position::FRONT_CENTRE,
        Position::MONO,
        Position::LFE,
        Position(20),
    ];
    let offered: Vec<(Position, u8, u8)> = speakers(&surround)
        .into_iter()
        .map(|speaker| (speaker.position, speaker.column, speaker.row))
        .collect();
    assert_eq!(
        offered,
        [
            (Position::FRONT_LEFT, 0, 0),
            (Position::FRONT_CENTRE, 2, 0),
            (Position::FRONT_RIGHT, 4, 0),
            (Position::LFE, 2, 1),
            (Position::REAR_RIGHT, 4, 2),
        ]
    );
    // Oracle: upstream's icons, cc-speaker-test-button.c.
    let icons: Vec<&str> = speakers(&surround)
        .into_iter()
        .map(|speaker| speaker.icon)
        .collect();
    assert_eq!(
        icons,
        [
            "audio-speaker-left-symbolic",
            "audio-speaker-center-symbolic",
            "audio-speaker-right-symbolic",
            "audio-subwoofer-symbolic",
            "audio-speaker-right-back-symbolic",
        ]
    );
    let mut mono = device("mono", NORM, false, false);
    mono.positions = vec![Position::MONO];
    let offered = speakers(&mono);
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].name, messages::MONO);
    assert_eq!(offered[0].icon, "audio-speaker-center-symbolic");
    assert_eq!((offered[0].column, offered[0].row), (2, 0));
}

#[test]
fn each_slider_is_named_as_upstream_names_it_to_a_screen_reader() {
    // Oracle: upstream's accessible labels of the balance, fade and
    // subwoofer sliders (`cc-balance-slider.c`, `cc-fade-slider.c`,
    // `cc-subwoofer-slider.c`).
    assert_eq!(slider_name(actions::BALANCE), messages::BALANCE);
    assert_eq!(slider_name(actions::FADE), messages::FADE);
    assert_eq!(slider_name(actions::SUBWOOFER), messages::SUBWOOFER);
    // A slider of another action is named as the balance is.
    assert_eq!(slider_name("sound.other"), messages::BALANCE);
}

#[test]
fn the_test_s_sound_is_a_second_of_pink_noise_that_starts_and_ends_in_silence() {
    // Requirement: M22.137, the speaker test. Technique: the signal's
    // properties. Oracle: pink noise's spectrum falls by 3 dB an octave,
    // so the energy of a first difference -- which weighs high
    // frequencies -- is below half the signal's own, where white noise's is
    // twice its own (Kellet's economy filter keeps a little of the white
    // noise, so its share is about a third).
    let sound = test_sound();
    assert_eq!(sound.len(), usize::try_from(TEST_RATE).unwrap_or(0));
    let loudest = sound
        .iter()
        .fold(0.0_f32, |loudest, sample| loudest.max(sample.abs()));
    assert!((loudest - TEST_PEAK).abs() < 0.05, "{loudest}");
    assert!(sound[0].abs() < f32::EPSILON);
    assert!(sound[sound.len() - 1].abs() < f32::EPSILON);
    let energy: f64 = sound.iter().map(|sample| f64::from(*sample).powi(2)).sum();
    let changes: f64 = sound
        .windows(2)
        .map(|pair| f64::from(pair[1] - pair[0]).powi(2))
        .sum();
    assert!(changes < energy / 2.0, "{changes} of {energy}");
    // The same every time.
    assert_eq!(test_sound(), sound);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_entry_chosen_makes_its_device_the_default(
        defaulted in 0_usize..3,
        picked in 0_usize..4,
    ) {
        // Whatever the default, choosing an entry asks for nothing but its
        // port and its device: the requests' end state is the entry's.
        let mut devices = laptop();
        devices.outputs.push(device("hdmi", NORM, false, false));
        devices.defaults.output = ["analog", "hdmi", "gone"]
            .get(defaulted)
            .map(|name| (*name).to_owned());
        let entries = choices(&devices, Direction::Output);
        let Some(entry) = entries.get(picked % entries.len()) else {
            return Ok(());
        };
        for request in chosen(&devices, Direction::Output, &entry.key) {
            match request {
                Request::Port(_, device, port) => {
                    prop_assert_eq!(&device, &entry.device.name);
                    prop_assert_eq!(Some(port), entry.port.map(|port| port.name.clone()));
                }
                Request::Default(_, device) => prop_assert_eq!(&device, &entry.device.name),
                other => prop_assert!(false, "{:?}", other),
            }
        }
    }
}
