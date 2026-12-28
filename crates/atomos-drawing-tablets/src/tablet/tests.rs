// SPDX-License-Identifier: Apache-2.0

//! The tablet file's reader: every key read as libwacom 2.20.1's
//! `libwacom_parse_tablet_keyfile` reads it -- libwacom's own example file
//! among them -- and each value libwacom warns of, aborts on or passes over
//! refused at its line; and the facts libinput takes of a tablet.

use std::borrow::Cow;

use atomos_desktop_entry::keyfile::Malformed;

use super::{
    Button, Class, Control, Error, FALLBACK_ERASER, FALLBACK_PEN, IGNORED, Integration, Key, Named,
    Position, Refusal, Tablet, Target, read,
};
use crate::identity::{Bus, StylusId, Unidentified, Unmatched, WACOM};

/// libwacom 2.20.1's `data/wacom.example`, its comments left out: every key
/// a tablet holds.
const EXAMPLE: &str = "\
[Device]
Name=Wacom Intuos4 6x9
ModelName=
DeviceMatch=usb|056a|00bc;bluetooth|056a|00bc;
PairedIDs=usb|056a|0335
Class=Bamboo
Width=229
Height=152
IntegratedIn=Display;System
Layout=wacom-bamboo-16fg-m-pt.svg
Styli=0x802;0x804;0x40802;0x80c;0x80a;0x4080a;0x90a;0x20802;0x902;

[Features]
Stylus=true
Reversible=false
Touch=false
TouchSwitch=false
NumRings=1
NumDials=1
NumStrips=1
StatusLEDs=Ring;Ring2

[Buttons]
Left=A;B
Right=C;D
Top=
Bottom=
EvdevCodes=BTN_LEFT;BTN_MIDDLE;BTN_RIGHT;0x113
OLEDs=B;C
Ring=A
RingNumModes=4
Ring2=B;C;D
Strip=
StripsNumModes=4
Dial=
DialNumModes=0

[Keys]
KeyCodes=0;KEY_CONTROLPANEL;KEY_ONSCREEN_KEYBOARD;KEY_BUTTONCONFIG;SW_MUTE_DEVICE
";

/// Verifies: REQ-COMPOSITOR-12. Technique: syntax (every key of libwacom's
/// example file). Oracle: specification (libwacom 2.20.1's
/// `data/wacom.example` and `libwacom_parse_tablet_keyfile`).
#[test]
fn every_key_of_libwacom_s_example_reads_as_libwacom_reads_it() {
    let description = read("wacom.example", EXAMPLE).expect("read");
    let tablet = description.tablet();
    assert_eq!(tablet.file(), "wacom.example");
    assert_eq!(tablet.name(), "Wacom Intuos4 6x9");
    assert_eq!(tablet.model(), None, "an empty ModelName is none");
    let matches: Vec<String> = tablet.matches().iter().map(ToString::to_string).collect();
    assert_eq!(matches, ["usb|056a|00bc", "bluetooth|056a|00bc"]);
    assert_eq!(
        tablet.paired(),
        None,
        "the example's PairedIDs, which libwacom reads not"
    );
    assert_eq!(tablet.class(), Class::Bamboo);
    assert_eq!((tablet.width(), tablet.height()), (Some(229), Some(152)));
    assert_eq!(
        tablet.described_integration(),
        Some(Integration {
            display: true,
            system: true,
            remote: false
        })
    );
    let features = tablet.features();
    assert_eq!(
        (
            features.stylus(),
            features.touch(),
            features.reversible(),
            features.touch_switch()
        ),
        (true, false, false, false)
    );
    assert_eq!((tablet.rings(), tablet.strips(), tablet.dials()), (1, 1, 1));
    assert_eq!(tablet.status_leds(), [Control::Ring, Control::Ring2]);
    assert!(tablet.pad());
    let styli: Vec<Named> = [
        0x802, 0x804, 0x40802, 0x80c, 0x80a, 0x4080a, 0x90a, 0x20802, 0x902,
    ]
    .map(|tool| Named::Id(StylusId::new(WACOM, tool)))
    .into();
    assert_eq!(description.styli(), styli);
}

/// Verifies: REQ-COMPOSITOR-12. Technique: syntax (the buttons, modes
/// and keys of libwacom's example file). Oracle: specification (libwacom
/// 2.20.1's `data/wacom.example`, `libwacom_parse_buttons` and
/// `set_key_codes_from_string`).
#[test]
fn the_example_s_buttons_modes_and_keys_read_as_libwacom_reads_them() {
    let description = read("wacom.example", EXAMPLE).expect("read");
    let tablet = description.tablet();
    assert_eq!(
        tablet.buttons(),
        [
            Button {
                position: Some(Position::Left),
                switches: Some(Control::Ring),
                target: Target::Next,
                oled: false,
                code: 0x110,
            },
            Button {
                position: Some(Position::Left),
                switches: Some(Control::Ring2),
                target: Target::Mode(0),
                oled: true,
                code: 0x112,
            },
            Button {
                position: Some(Position::Right),
                switches: Some(Control::Ring2),
                target: Target::Mode(1),
                oled: true,
                code: 0x111,
            },
            Button {
                position: Some(Position::Right),
                switches: Some(Control::Ring2),
                target: Target::Mode(2),
                oled: false,
                code: 0x113,
            },
        ]
    );
    let modes = tablet.modes();
    assert_eq!(
        [
            Control::Ring,
            Control::Ring2,
            Control::Strip,
            Control::Strip2,
            Control::Dial,
            Control::Dial2
        ]
        .map(|control| modes.of(control)),
        [4, 3, 4, 4, 0, 0],
        "a number given, or the switches counted"
    );
    assert_eq!(
        tablet.keys(),
        [
            Key::Key(0),
            Key::Key(0x243),
            Key::Key(0x278),
            Key::Key(0x240),
            Key::Switch(0x0e)
        ]
    );
    let button = tablet.buttons()[1];
    assert_eq!(
        (
            button.position(),
            button.switches(),
            button.target(),
            button.oled(),
            button.code()
        ),
        (
            Some(Position::Left),
            Some(Control::Ring2),
            Target::Mode(0),
            true,
            0x112
        )
    );
    assert_eq!(Control::Strip2.word(), "Strip2");
}

/// Verifies: REQ-COMPOSITOR-12. Technique: partition (a match given once
/// and twice in one file). Oracle: specification (libwacom 2.20.1's
/// `libwacom_add_match`, which keeps a match once).
#[test]
fn a_match_given_twice_in_a_file_is_one() {
    let twice = read(
        "t.tablet",
        "[Device]\nName=T\nDeviceMatch=usb|056a|0001;usb|056a|0002;usb|056a|0001\n",
    )
    .expect("read");
    let matches: Vec<String> = twice
        .tablet()
        .matches()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        matches,
        ["usb|056a|0001", "usb|056a|0002"],
        "a match given twice is one"
    );
}

/// A tablet file whose `[Device]` gives `device` after its name and its
/// match, and `rest` after it.
fn tablet_file(device: &str, rest: &str) -> String {
    format!("[Device]\nName=T\nDeviceMatch=usb|056a|0001\n{device}{rest}")
}

/// Each text of `cases` refused at its line by what it says.
fn refused_at(cases: Vec<(String, usize, Refusal)>) {
    for (text, line, refusal) in cases {
        assert_eq!(
            read("t.tablet", &text),
            Err(Error::Refused { line, refusal }),
            "{text}"
        );
    }
}

/// Verifies: REQ-COMPOSITOR-12. Technique: decision-table (each group
/// and key libwacom passes over silently, a key given for a language, and
/// each key `[Device]` needs missing). Oracle: specification (libwacom
/// 2.20.1's `libwacom_parse_tablet_keyfile`), each refused at its line.
#[test]
fn every_device_group_and_key_libwacom_passes_over_is_refused_at_its_line() {
    let key = |group: &str, key: &str| Refusal::Key {
        group: group.to_owned(),
        key: key.to_owned(),
    };
    refused_at(vec![
        (
            tablet_file("", "[Pen]\n"),
            4,
            Refusal::Group("Pen".to_owned()),
        ),
        (tablet_file("Colour=red\n", ""), 4, key("Device", "Colour")),
        (
            tablet_file("Name[de]=T\n", ""),
            4,
            Refusal::Localised("Name".to_owned()),
        ),
        (
            tablet_file("", "[Features]\nPairedIDs=\n"),
            5,
            key("Features", "PairedIDs"),
        ),
        (
            "[Device]\nDeviceMatch=usb|056a|0001\n".to_owned(),
            1,
            Refusal::Missing("Name"),
        ),
        (
            "[Device]\nName=T\n".to_owned(),
            1,
            Refusal::Missing("DeviceMatch"),
        ),
        (
            "[Device]\nName=T\nDeviceMatch=\n".to_owned(),
            3,
            Refusal::Missing("DeviceMatch"),
        ),
    ]);
    assert!(matches!(
        read("t.tablet", "Name=T\n"),
        Err(Error::KeyFile(_))
    ));
}

/// Verifies: REQ-COMPOSITOR-12. Technique: decision-table (each value of
/// `[Device]` libwacom warns of or aborts on: a match, a class, a size, an
/// integration, a layout and a stylus that are none). Oracle:
/// specification (libwacom 2.20.1's `libwacom_parse_tablet_keyfile` and
/// `libwacom_match_from_string`), each refused at its line.
#[test]
fn every_device_value_libwacom_warns_of_is_refused_at_its_line() {
    refused_at(vec![
        (
            "[Device]\nName=T\nDeviceMatch=usb|56a\n".to_owned(),
            3,
            Refusal::Match(Unmatched("usb|56a".to_owned())),
        ),
        (
            tablet_file("PairedID=pci|0001|0002\n", ""),
            4,
            Refusal::Match(Unmatched("pci|0001|0002".to_owned())),
        ),
        (
            tablet_file("PairedID=generic\n", ""),
            4,
            Refusal::Match(Unmatched("generic".to_owned())),
        ),
        (
            tablet_file("Class=Tablet\n", ""),
            4,
            Refusal::Class("Tablet".to_owned()),
        ),
        (
            tablet_file("Width=9\n", ""),
            4,
            Refusal::Inches {
                key: "Width",
                value: 9,
            },
        ),
        (
            tablet_file("Height=-3\n", ""),
            4,
            Refusal::Range {
                key: "Height",
                value: -3,
                most: 65535,
            },
        ),
        (
            tablet_file("Width=wide\n", ""),
            4,
            Refusal::Malformed {
                key: "Width",
                malformed: Malformed::Integer("wide".to_owned()),
            },
        ),
        (
            tablet_file("IntegratedIn=Pocket\n", ""),
            4,
            Refusal::Integration("Pocket".to_owned()),
        ),
        (
            tablet_file("Layout=../x.svg\n", ""),
            4,
            Refusal::Layout("../x.svg".to_owned()),
        ),
        (
            tablet_file("Layout=a\\\\b.svg\n", ""),
            4,
            Refusal::Layout("a\\b.svg".to_owned()),
        ),
        (
            tablet_file("Styli=0x802;0xzz;\n", ""),
            4,
            Refusal::Stylus(Unidentified("0xzz".to_owned())),
        ),
        (
            tablet_file("Styli=802\n", ""),
            4,
            Refusal::StylusNamed("802".to_owned()),
        ),
    ]);
}

/// Verifies: REQ-COMPOSITOR-12. Technique: decision-table (each value of
/// `[Features]` libwacom warns of or passes over silently, and the two
/// combinations it calls impossible). Oracle: specification (libwacom
/// 2.20.1's `libwacom_parse_features` and `libwacom_parse_tablet_keyfile`),
/// each refused at its line.
#[test]
fn every_feature_libwacom_warns_of_is_refused_at_its_line() {
    refused_at(vec![
        (
            tablet_file("IntegratedIn=Display\n", "[Features]\nReversible=true\n"),
            6,
            Refusal::Impossible("a tablet integrated in a display is not reversible"),
        ),
        (
            tablet_file("", "[Features]\nTouchSwitch=true\n"),
            5,
            Refusal::Impossible("a tablet without touch has no switch for it"),
        ),
        (
            tablet_file("", "[Features]\nTouch=maybe\n"),
            5,
            Refusal::Malformed {
                key: "Touch",
                malformed: Malformed::Boolean("maybe".to_owned()),
            },
        ),
        (
            tablet_file("", "[Features]\nNumStrips=256\n"),
            5,
            Refusal::Range {
                key: "NumStrips",
                value: 256,
                most: 255,
            },
        ),
        (
            tablet_file("", "[Features]\nStatusLEDs=Wheel\n"),
            5,
            Refusal::Led("Wheel".to_owned()),
        ),
    ]);
}

/// Verifies: REQ-COMPOSITOR-12. Technique: decision-table (each button,
/// code and key libwacom warns of or passes over silently). Oracle:
/// specification (libwacom 2.20.1's `libwacom_parse_buttons_key`,
/// `set_button_codes_from_string`, `set_button_codes_from_heuristics` and
/// `set_key_codes_from_string`), each refused at its line.
#[test]
fn every_button_and_key_libwacom_warns_of_is_refused_at_its_line() {
    refused_at(vec![
        (
            tablet_file("", "[Buttons]\nLeft=a\n"),
            5,
            Refusal::Letter("a".to_owned()),
        ),
        (
            tablet_file("", "[Buttons]\nLeft=AB\n"),
            5,
            Refusal::Letter("AB".to_owned()),
        ),
        (
            tablet_file("", "[Buttons]\nLeft=A;C\n"),
            4,
            Refusal::Gap('B'),
        ),
        (
            tablet_file("", "[Buttons]\nLeft=A\nRight=A\n"),
            6,
            Refusal::Positions('A'),
        ),
        (
            tablet_file("", "[Buttons]\nLeft=A;B;C;D;E\nRing=A;B;C;D;E\n"),
            6,
            Refusal::Targets(5),
        ),
        (
            tablet_file("", "[Buttons]\nLeft=A\nRing=A\nStrip=A\n"),
            7,
            Refusal::Switches('A'),
        ),
        (
            tablet_file("", "[Buttons]\nLeft=A;B\nEvdevCodes=BTN_0\n"),
            6,
            Refusal::Codes {
                codes: 1,
                buttons: 2,
            },
        ),
        (
            tablet_file("", "[Buttons]\nLeft=A\nEvdevCodes=BTN_STYLUS\n"),
            6,
            Refusal::Code("BTN_STYLUS".to_owned()),
        ),
        (
            tablet_file("", "[Buttons]\nLeft=A\nEvdevCodes=0x14b\n"),
            6,
            Refusal::Code("0x14b".to_owned()),
        ),
        (
            tablet_file("Class=Bamboo\n", "[Buttons]\nLeft=A;B;C;D;E\n"),
            5,
            Refusal::Uncoded('E'),
        ),
        (
            tablet_file("", "[Buttons]\nRingNumModes=-1\n"),
            5,
            Refusal::Range {
                key: "RingNumModes",
                value: -1,
                most: 255,
            },
        ),
        (
            tablet_file("", "[Keys]\nKeyCodes=KEY_A\n"),
            5,
            Refusal::KeyCode("KEY_A".to_owned()),
        ),
        (
            tablet_file("", "[Keys]\nKeyCodes=SW_LID\n"),
            5,
            Refusal::KeyCode("SW_LID".to_owned()),
        ),
        (
            tablet_file("", "[Keys]\nKeyCodes=none\n"),
            5,
            Refusal::KeyCode("none".to_owned()),
        ),
        (
            tablet_file("", "[Keys]\nKeyCodes=0x10000\n"),
            5,
            Refusal::KeyCode("0x10000".to_owned()),
        ),
        (
            tablet_file("", &format!("[Keys]\nKeyCodes={}\n", ["0"; 33].join(";"))),
            5,
            Refusal::Keys(33),
        ),
    ]);
    assert_eq!(
        Error::Refused {
            line: 4,
            refusal: Refusal::Gap('B')
        }
        .to_string(),
        "line 4: the buttons skip B: a pad's are A and the letters after it"
    );
}

/// Verifies: REQ-COMPOSITOR-12. Technique: exhaustive (every control's
/// word as a status LED; a key by its code in hexadecimal). Oracle:
/// specification (libwacom 2.20.1's `libwacom_parse_features` and
/// `set_key_codes_from_string`).
#[test]
fn every_control_reads_by_its_word_and_a_key_by_its_code() {
    let controls = [
        Control::Ring,
        Control::Ring2,
        Control::Strip,
        Control::Strip2,
        Control::Dial,
        Control::Dial2,
    ];
    let words = controls.map(Control::word).join(";");
    let leds = tablet("", &format!("[Features]\nStatusLEDs={words}\n"));
    assert_eq!(leds.status_leds(), controls);
    assert_eq!(words, "Ring;Ring2;Strip;Strip2;Dial;Dial2");
    let keys = tablet("", "[Keys]\nKeyCodes=0x241;0\n");
    assert_eq!(keys.keys(), [Key::Key(0x241), Key::Key(0)]);
}

/// Verifies: REQ-COMPOSITOR-12. Technique: exhaustive (each key libwacom
/// reads in no tablet that the release carries). Oracle: specification
/// (libwacom 2.20.1 reads none of them: `libwacom_parse_tablet_keyfile`).
#[test]
fn the_keys_libwacom_reads_in_no_tablet_are_passed_over_as_it_passes_them() {
    for (group, key, why) in IGNORED {
        let text = format!("[Device]\nName=T\nDeviceMatch=usb|056a|0001\n[{group}]\n{key}=4\n");
        let read = read("t.tablet", &text)
            .unwrap_or_else(|error| panic!("{key}: {}", atomos_error::said(&error)));
        assert_eq!(read.tablet().name(), "T", "{why}");
    }
}

/// Verifies: REQ-COMPOSITOR-12. Technique: partition (styli named; none
/// named with styli taken, said or not; none taken; and no `[Features]`).
/// Oracle: specification (libwacom 2.20.1's
/// `libwacom_parse_tablet_keyfile`: its two fallback styli, the eraser's
/// identifier first, where `Stylus` is true or a `[Features]` does not
/// give it).
#[test]
fn a_tablet_naming_no_styli_takes_libwacom_s_two_fallbacks_unless_it_takes_none() {
    let fallbacks = [Named::Id(FALLBACK_ERASER), Named::Id(FALLBACK_PEN)];
    let styli = |rest: &str| {
        read("t.tablet", &tablet_file("", rest))
            .expect("read")
            .styli
    };
    assert_eq!(styli(""), [], "no [Features], whose Stylus GLib would say");
    assert_eq!(styli("[Features]\nTouch=true\n"), fallbacks);
    assert_eq!(styli("[Features]\nStylus=true\n"), fallbacks);
    assert_eq!(styli("[Features]\nStylus=false\n"), []);
    assert_eq!(
        read(
            "t.tablet",
            &tablet_file("Styli=@isdv4-aes;0x56a:0x1;\n", "")
        )
        .expect("read")
        .styli,
        [
            Named::Group("isdv4-aes".to_owned()),
            Named::Id(StylusId::new(WACOM, 1))
        ]
    );
}

/// Verifies: REQ-COMPOSITOR-12. Technique: decision-table (each class, and
/// a Bamboo's and an Intuos's pad without codes). Oracle: specification
/// (libwacom 2.20.1's `libwacom_class_string_to_enum` and
/// `set_button_codes_from_heuristics`).
#[test]
fn a_pad_without_codes_takes_the_order_libwacom_assumes_for_its_class() {
    for (word, class) in [
        ("", Class::Unknown),
        ("Intuos3", Class::Intuos3),
        ("Intuos4", Class::Intuos4),
        ("Intuos5", Class::Intuos5),
        ("Cintiq", Class::Cintiq),
        ("Bamboo", Class::Bamboo),
        ("Graphire", Class::Graphire),
        ("Intuos", Class::Intuos),
        ("Intuos2", Class::Intuos2),
        ("ISDV4", Class::Isdv4),
        ("PenDisplay", Class::PenDisplay),
        ("Remote", Class::Remote),
    ] {
        let read = read("t.tablet", &tablet_file(&format!("Class={word}\n"), "")).expect("read");
        assert_eq!(read.tablet().class(), class, "{word}");
    }
    let codes = |class: &str, letters: &str| -> Vec<u16> {
        read(
            "t.tablet",
            &tablet_file(
                &format!("Class={class}\n"),
                &format!("[Buttons]\nLeft={letters}\n"),
            ),
        )
        .expect("read")
        .tablet()
        .buttons()
        .iter()
        .map(|button| button.code())
        .collect()
    };
    assert_eq!(codes("Graphire", "A;B;C;D"), [0x110, 0x111, 0x115, 0x116]);
    assert_eq!(
        codes("Intuos4", "A;B;C;D;E;F;G;H;I;J;K;L;M;N;O;P;Q;R"),
        [
            0x100, 0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x107, 0x108, 0x109, 0x130, 0x131,
            0x132, 0x133, 0x134, 0x135, 0x126, 0x127
        ]
    );
}

/// The tablet `description` describes, its `[Device]` given `device`.
fn tablet(device: &str, rest: &str) -> Tablet {
    read("t.tablet", &tablet_file(device, rest))
        .expect("read")
        .tablet
}

/// Verifies: REQ-COMPOSITOR-16. Technique: decision-table (an integration
/// given, given empty, or not given and the kernel's properties direct or
/// not; reversible or not; Wacom's and another vendor's, with an AES pen or
/// none). Oracle: specification (libwacom 2.20.1's `get_device_info` and
/// `libwacom_get_integration_flags`, libinput 1.33.1's
/// `tablet_init_left_handed`, `tablet_is_display_tablet` and
/// `tablet_is_aes`).
#[test]
fn a_tablet_s_integration_hand_and_smoothing_are_libinput_s() {
    let unsaid = tablet("", "");
    assert_eq!(unsaid.described_integration(), None);
    assert!(unsaid.integration(true).display());
    assert!(!unsaid.integration(false).display());
    let nowhere = tablet("IntegratedIn=\n", "");
    assert_eq!(
        nowhere.integration(true),
        Integration::default(),
        "the description decides"
    );
    let laptop = tablet("IntegratedIn=Display;System;Remote\n", "");
    let integration = laptop.integration(false);
    assert_eq!(
        (
            integration.display(),
            integration.system(),
            integration.remote()
        ),
        (true, true, true)
    );
    assert!(integration.display_tablet());
    let integrated = |system, remote| Integration {
        display: false,
        system,
        remote,
    };
    assert!(integrated(true, false).display_tablet());
    assert!(!integrated(false, true).display_tablet());
    assert!(tablet("", "[Features]\nReversible=true\n").left_handed());
    assert!(!unsaid.left_handed());
    let taking = |styli: Vec<StylusId>| {
        let mut taking = tablet("", "");
        taking.styli = Cow::Owned(styli);
        taking
    };
    let aes = taking(vec![
        StylusId::new(WACOM, 0x11),
        StylusId::new(WACOM, 0x802),
    ]);
    assert!(!aes.smoothed(WACOM), "Wacom's AES pens are not smoothed");
    assert!(aes.smoothed(0x04f3), "another vendor's are");
    assert!(taking(vec![StylusId::new(WACOM, 0x802)]).smoothed(WACOM));
    assert!(
        taking(vec![StylusId::new(1, 0x11)]).smoothed(WACOM),
        "0x11 of another vendor"
    );
    assert_eq!(
        aes.styli(),
        [StylusId::new(WACOM, 0x11), StylusId::new(WACOM, 0x802)]
    );
    assert_eq!(laptop.matches()[0].bus(), Some(Bus::Usb));
}
