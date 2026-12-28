// SPDX-License-Identifier: Apache-2.0

//! The constructors the carried tables are written by, each held to the
//! value whose fields it is given.

use std::borrow::Cow;

use super::{stylus, tablet, text};
use crate::identity::{Bus, Match, StylusId};
use crate::stylus::{Axes, Eraser, Kind, Stylus};
use crate::tablet::{
    Button, Class, Control, Features, Integration, Key, Modes, Position, Tablet, Target,
};

/// A tablet's matches, its name given.
const MATCHES: &[Match] = &[Match {
    bus: Some(Bus::Usb),
    vendor: 0x056a,
    product: 0x00b9,
    name: Some(Cow::Borrowed("Wacom Intuos4 6x9")),
    uniq: None,
}];

/// A pad's one button, switching its ring's mode.
const BUTTONS: &[Button] = &[Button {
    position: Some(Position::Left),
    switches: Some(Control::Ring),
    target: Target::Next,
    oled: true,
    code: 0x100,
}];

/// A tablet's one stylus, and a stylus's one paired stylus.
const STYLI: &[StylusId] = &[StylusId {
    vendor: 0x056a,
    tool: 0x802,
}];

/// Verifies: REQ-COMPOSITOR-12. Technique: decision-table (a text given
/// and none). Oracle: specification (the text borrowed, or none).
#[test]
fn a_text_is_borrowed_where_it_is_written() {
    assert_eq!(text(Some("PTK-640")), Some(Cow::Borrowed("PTK-640")));
    assert_eq!(text(None), None);
}

/// Verifies: REQ-COMPOSITOR-12. Technique: scenario (a tablet of every
/// field, its model and its pairing given, and one of none). Oracle:
/// specification (`Tablet`'s fields, each the argument in its place).
#[test]
fn a_tablet_is_its_arguments_in_its_fields_order() {
    let paired = Match {
        bus: Some(Bus::Usb),
        vendor: 0x056a,
        product: 0x00ba,
        name: None,
        uniq: None,
    };
    let integration = Integration {
        display: true,
        system: false,
        remote: false,
    };
    let features = Features {
        stylus: true,
        touch: false,
        reversible: true,
        touch_switch: false,
    };
    let modes = Modes {
        ring: 4,
        ..Modes::default()
    };
    let made = tablet(
        "a.tablet",
        "A",
        Some("PTK-640"),
        MATCHES,
        Some(paired.clone()),
        Class::Intuos4,
        Some(223),
        Some(139),
        Some(integration),
        STYLI,
        features,
        1,
        2,
        3,
        &[Control::Ring],
        true,
        BUTTONS,
        modes,
        &[Key::Switch(0xe)],
    );
    assert_eq!(
        made,
        Tablet {
            file: Cow::Borrowed("a.tablet"),
            name: Cow::Borrowed("A"),
            model: Some(Cow::Borrowed("PTK-640")),
            matches: Cow::Borrowed(MATCHES),
            paired: Some(paired),
            class: Class::Intuos4,
            width: Some(223),
            height: Some(139),
            integration: Some(integration),
            styli: Cow::Borrowed(STYLI),
            features,
            rings: 1,
            strips: 2,
            dials: 3,
            status_leds: Cow::Borrowed(&[Control::Ring]),
            pad: true,
            buttons: Cow::Borrowed(BUTTONS),
            modes,
            keys: Cow::Borrowed(&[Key::Switch(0xe)]),
        }
    );
    let bare = tablet(
        "b.tablet",
        "B",
        None,
        &[],
        None,
        Class::Unknown,
        None,
        None,
        None,
        &[],
        Features::default(),
        0,
        0,
        0,
        &[],
        false,
        &[],
        Modes::default(),
        &[],
    );
    assert_eq!((bare.model(), bare.paired()), (None, None));
    assert_eq!(bare.matches(), &[] as &[Match]);
}

/// Verifies: REQ-COMPOSITOR-14. Technique: scenario (a stylus of a group,
/// paired, and one of none). Oracle: specification (`Stylus`'s fields,
/// each the argument in its place).
#[test]
fn a_stylus_is_its_arguments_in_its_fields_order() {
    let axes = Axes {
        tilt: true,
        rotation: false,
        distance: true,
        pressure: true,
        slider: false,
    };
    let made = stylus(
        StylusId::new(0x056a, 0x80a),
        "Grip Pen Eraser",
        Some("intuos4"),
        STYLI,
        false,
        Eraser::Invert,
        false,
        true,
        false,
        2,
        axes,
        Kind::General,
    );
    assert_eq!(
        made,
        Stylus {
            id: StylusId {
                vendor: 0x056a,
                tool: 0x80a,
            },
            name: Cow::Borrowed("Grip Pen Eraser"),
            group: Some(Cow::Borrowed("intuos4")),
            paired: Cow::Borrowed(STYLI),
            has_eraser: false,
            eraser: Eraser::Invert,
            lens: false,
            wheel: true,
            generic: false,
            buttons: 2,
            axes,
            kind: Kind::General,
        }
    );
    let ungrouped = stylus(
        StylusId::new(0, 0xfffff),
        "General Pen",
        None,
        &[],
        true,
        Eraser::None,
        true,
        false,
        true,
        0,
        axes,
        Kind::General,
    );
    assert_eq!(ungrouped.group(), None);
}
