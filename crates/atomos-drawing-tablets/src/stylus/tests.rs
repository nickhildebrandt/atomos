// SPDX-License-Identifier: Apache-2.0

//! The stylus file's reader: every key read as libwacom 2.20.1's
//! `libwacom_parse_stylus_keyfile` reads it, and each value libwacom warns
//! of refused at its line; and the facts a tool of a stylus has to
//! libinput.

use std::borrow::Cow;

use atomos_desktop_entry::keyfile::Malformed;

use super::{Axes, Entry, Eraser, Error, Kind, Refusal, Stylus, read};
use crate::identity::{StylusId, WACOM};

/// A stylus file of every key, an alias, and a stylus of the generic
/// vendor.
const FILE: &str = "\
# styli
[0x802]
Name=Grip Pen
Group=intuos4
PairedStylusIds=0x80a;0x0:0xffffe;
EraserType=None
HasLens=false
HasWheel=false
IsGenericStylus=false
Buttons=2
Axes=Tilt;Pressure;Distance;
Type=General

[0x0:0xffffe]
Name=General Pen Eraser
EraserType=Invert
Buttons=2
Axes=Pressure;Slider;RotationZ
Type=3D
IsGenericStylus=true

[0x56a:0x11]
AliasOf=0x1
";

/// Verifies: REQ-COMPOSITOR-12. Technique: syntax (every key of a stylus,
/// an alias with none of them, a group named by a vendor and a tool).
/// Oracle: specification (libwacom 2.20.1's `libwacom_parse_stylus_keyfile`).
#[test]
fn every_key_of_a_stylus_is_read_and_an_alias_keeps_what_it_does_not_say() {
    let entries = read(FILE).expect("read");
    assert_eq!(entries.len(), 3);
    let pen = &entries[0];
    assert_eq!(
        pen,
        &Entry {
            line: 2,
            id: StylusId::new(WACOM, 0x802),
            alias_of: None,
            name: Some("Grip Pen".to_owned()),
            group: Some("intuos4".to_owned()),
            paired: Some(vec![StylusId::new(WACOM, 0x80a), StylusId::new(0, 0xffffe)]),
            eraser: Some(Eraser::None),
            lens: Some(false),
            wheel: Some(false),
            generic: Some(false),
            buttons: Some(2),
            axes: Some(Axes {
                tilt: true,
                rotation: false,
                distance: true,
                pressure: true,
                slider: false,
            }),
            kind: Some(Kind::General),
        }
    );
    let eraser = &entries[1];
    assert_eq!(eraser.id, StylusId::new(0, 0xffffe));
    assert_eq!(eraser.kind, Some(Kind::ThreeDimensional));
    assert_eq!(eraser.eraser, Some(Eraser::Invert));
    assert_eq!(
        eraser.axes,
        Some(Axes {
            tilt: false,
            rotation: true,
            distance: false,
            pressure: true,
            slider: true,
        })
    );
    let alias = &entries[2];
    assert_eq!(alias.line, 22);
    assert_eq!(alias.alias_of, Some(StylusId::new(WACOM, 1)));
    assert_eq!(
        (alias.name.as_ref(), alias.kind, alias.buttons),
        (None, None, None)
    );
}

/// Verifies: REQ-COMPOSITOR-12. Technique: decision-table (each value
/// libwacom warns of or passes over: a group of no stylus, an unknown and
/// a localised key, a boolean, a number, a number past a byte, an eraser,
/// an axis, an axis twice, a kind, an alias and a pairing of no stylus, no
/// name and no kind). Oracle: specification (libwacom 2.20.1's warnings in
/// `libwacom_parse_stylus_keyfile`), each refused at its line.
#[test]
fn every_value_libwacom_warns_of_is_refused_at_its_line() {
    let refusals: [(&str, usize, Refusal); 15] = [
        (
            "[pen]\nName=a\nType=General\n",
            1,
            Refusal::Identifier(crate::identity::Unidentified("pen".to_owned())),
        ),
        (
            "[0x1]\nName=a\nType=General\nColour=red\n",
            4,
            Refusal::Key("Colour".to_owned()),
        ),
        (
            "[0x1]\nName=a\nName[de]=b\nType=General\n",
            3,
            Refusal::Localised("Name".to_owned()),
        ),
        (
            "[0x1]\nName=a\nType=General\nHasLens=yes\n",
            4,
            Refusal::Malformed {
                key: "HasLens",
                malformed: Malformed::Boolean("yes".to_owned()),
            },
        ),
        (
            "[0x1]\nName=a\nType=General\nButtons=two\n",
            4,
            Refusal::Malformed {
                key: "Buttons",
                malformed: Malformed::Integer("two".to_owned()),
            },
        ),
        (
            "[0x1]\nName=a\nType=General\nButtons=256\n",
            4,
            Refusal::Buttons(256),
        ),
        (
            "[0x1]\nName=a\nType=General\nButtons=-1\n",
            4,
            Refusal::Buttons(-1),
        ),
        (
            "[0x1]\nName=a\nType=General\nEraserType=Rubber\n",
            4,
            Refusal::Eraser("Rubber".to_owned()),
        ),
        (
            "[0x1]\nName=a\nType=General\nAxes=Tilt;Yaw\n",
            4,
            Refusal::Axis("Yaw".to_owned()),
        ),
        (
            "[0x1]\nName=a\nType=General\nAxes=Tilt;Tilt\n",
            4,
            Refusal::AxisTwice("Tilt".to_owned()),
        ),
        (
            "[0x1]\nName=a\nType=Brush\n",
            3,
            Refusal::Kind("Brush".to_owned()),
        ),
        (
            "[0x1]\nAliasOf=one\n",
            2,
            Refusal::Identifier(crate::identity::Unidentified("one".to_owned())),
        ),
        (
            "[0x1]\nName=a\nType=General\nPairedStylusIds=0x2;two\n",
            4,
            Refusal::Identifier(crate::identity::Unidentified("two".to_owned())),
        ),
        ("[0x1]\nType=General\n", 1, Refusal::Unsaid("name")),
        ("[0x1]\nName=a\n", 1, Refusal::Unsaid("kind")),
    ];
    for (text, line, refusal) in refusals {
        assert_eq!(read(text), Err(Error::Refused { line, refusal }), "{text}");
    }
    assert_eq!(
        Error::Refused {
            line: 3,
            refusal: Refusal::Kind("Brush".to_owned())
        }
        .to_string(),
        "line 3: \"Brush\" is no stylus's kind: General, Inking, Airbrush, Classic, Marker, Stroke, \
         Puck, 3D or Mobile"
    );
}

/// Verifies: REQ-COMPOSITOR-12. Technique: decision-table (a line before
/// any group; an escape GLib knows not, and a list ending in a backslash,
/// in a string, a list of axes and a list of styli). Oracle:
/// specification (GLib's `g_key_file_get_string` and
/// `g_key_file_get_string_list`, which libwacom reads through), each
/// refused at its line.
#[test]
fn a_value_glib_does_not_read_is_refused_at_its_line() {
    assert!(matches!(read("Name=a\n"), Err(Error::KeyFile(_))));
    assert_eq!(
        read("[0x1]\nName=a\\q\nType=General\n"),
        Err(Error::Refused {
            line: 2,
            refusal: Refusal::Malformed {
                key: "Name",
                malformed: Malformed::Escape('q')
            },
        })
    );
    assert_eq!(
        read("[0x1]\nName=a\nType=General\nAxes=Tilt\\\n"),
        Err(Error::Refused {
            line: 4,
            refusal: Refusal::Malformed {
                key: "Axes",
                malformed: Malformed::Trailing
            },
        })
    );
    assert_eq!(
        read("[0x1]\nName=a\nType=General\nPairedStylusIds=0x2\\\n"),
        Err(Error::Refused {
            line: 4,
            refusal: Refusal::Malformed {
                key: "PairedStylusIds",
                malformed: Malformed::Trailing
            },
        })
    );
}

/// Verifies: REQ-COMPOSITOR-12. Technique: partition (each kind libwacom
/// names). Oracle: specification (libwacom 2.20.1's `type_from_str`).
#[test]
fn each_kind_reads_as_its_word() {
    for kind in [
        Kind::General,
        Kind::Inking,
        Kind::Airbrush,
        Kind::Classic,
        Kind::Marker,
        Kind::Stroke,
        Kind::Puck,
        Kind::ThreeDimensional,
        Kind::Mobile,
    ] {
        let text = format!("[0x1]\nName=a\nType={}\n", kind.word());
        assert_eq!(read(&text).expect("read")[0].kind, Some(kind));
    }
    for eraser in [Eraser::None, Eraser::Invert, Eraser::Button] {
        let text = format!(
            "[0x1]\nName=a\nType=General\nEraserType={}\n",
            eraser.word()
        );
        assert_eq!(read(&text).expect("read")[0].eraser, Some(eraser));
    }
}

/// A stylus of `kind` with `buttons` buttons, paired with an eraser or
/// not, of the eraser kind `eraser`.
fn stylus(kind: Kind, buttons: u8, has_eraser: bool, eraser: Eraser, generic: bool) -> Stylus {
    Stylus {
        id: StylusId::new(WACOM, 0x802),
        name: Cow::Borrowed("Pen"),
        group: None,
        paired: Cow::Borrowed(&[]),
        has_eraser,
        eraser,
        lens: false,
        wheel: true,
        generic,
        buttons,
        axes: Axes::default(),
        kind,
    }
}

/// Verifies: REQ-COMPOSITOR-14. Technique: decision-table (a puck and a
/// pen, of none to five buttons; an eraser end of its own or not; generic
/// or not; tilted or not). Oracle: specification (libinput 1.33.1's
/// `tool_set_bits_from_libwacom`, `tool_init_eraser_button` and
/// `libinput_tablet_tool_get_name`).
#[test]
fn a_tool_s_buttons_eraser_button_and_name_are_libinput_s() {
    assert_eq!(
        stylus(Kind::Puck, 5, false, Eraser::None, false).tool_buttons(),
        vec![0x110, 0x111, 0x112, 0x113, 0x114]
    );
    assert_eq!(
        stylus(Kind::General, 0, false, Eraser::None, false).tool_buttons(),
        Vec::<u16>::new()
    );
    assert_eq!(
        stylus(Kind::General, 2, false, Eraser::None, false).tool_buttons(),
        vec![0x14b, 0x14c]
    );
    assert_eq!(
        stylus(Kind::Mobile, 5, false, Eraser::None, false).tool_buttons(),
        vec![0x14b, 0x14c, 0x149]
    );
    assert!(!stylus(Kind::General, 2, true, Eraser::Invert, false).eraser_button_offered());
    assert!(stylus(Kind::General, 2, true, Eraser::None, false).eraser_button_offered());
    assert!(stylus(Kind::General, 2, false, Eraser::Invert, false).eraser_button_offered());
    assert_eq!(
        stylus(Kind::General, 2, false, Eraser::None, false).tool_name(),
        Some("Pen")
    );
    assert_eq!(
        stylus(Kind::General, 2, false, Eraser::None, true).tool_name(),
        None
    );
    let pen = stylus(Kind::Inking, 1, false, Eraser::Button, false);
    assert_eq!(
        (
            pen.id(),
            pen.name(),
            pen.group(),
            pen.paired(),
            pen.lens(),
            pen.wheel()
        ),
        (
            StylusId::new(WACOM, 0x802),
            "Pen",
            None,
            &[][..],
            false,
            true
        )
    );
    assert_eq!(
        (
            pen.eraser(),
            pen.buttons(),
            pen.kind(),
            pen.generic(),
            pen.has_eraser()
        ),
        (Eraser::Button, 1, Kind::Inking, false, false)
    );
    let axes = Axes {
        tilt: true,
        rotation: false,
        distance: true,
        pressure: false,
        slider: true,
    };
    assert_eq!(
        (
            axes.tilt(),
            axes.rotation(),
            axes.distance(),
            axes.pressure(),
            axes.slider()
        ),
        (true, false, true, false, true)
    );
    let tilted = |kind| {
        Stylus {
            axes,
            ..stylus(kind, 0, false, Eraser::None, false)
        }
        .tool_axes()
    };
    assert_eq!(tilted(Kind::General), axes, "a pen's tilt its tilt");
    assert_eq!(
        tilted(Kind::Puck),
        Axes {
            tilt: false,
            rotation: true,
            ..axes
        },
        "a puck's tilt its rotation"
    );
    assert_eq!(
        stylus(Kind::Puck, 0, false, Eraser::None, false).tool_axes(),
        Axes::default()
    );
}

/// Verifies: REQ-COMPOSITOR-14. Technique: exhaustive (every stylus of the
/// release) and scenario (the Grip Pen, paired with its eraser). Oracle:
/// specification (libwacom 2.20.1's `libwacom_setup_paired_attributes`,
/// which sets a pen's `has_eraser` and leaves its eraser kind its own, and
/// libinput 1.33.1's `tool_init_eraser_button`, which withholds the button
/// from a pen of `has_eraser` and the kind `Invert`).
#[test]
fn a_pen_with_an_eraser_end_is_offered_the_eraser_button_as_libinput_offers_it() {
    let carried = crate::database::carried();
    let pen = carried.stylus(0x802).expect("the Grip Pen");
    assert_eq!(
        (pen.has_eraser(), pen.eraser()),
        (true, Eraser::None),
        "paired with its eraser, of no eraser kind of its own"
    );
    assert!(pen.eraser_button_offered());
    let eraser = carried.stylus(0x80a).expect("its eraser");
    assert_eq!(eraser.eraser(), Eraser::Invert);
    let withheld: Vec<StylusId> = carried
        .styli()
        .iter()
        .filter(|stylus| !stylus.eraser_button_offered())
        .map(Stylus::id)
        .collect();
    assert_eq!(withheld, [], "no stylus of the release is withheld it");
}
