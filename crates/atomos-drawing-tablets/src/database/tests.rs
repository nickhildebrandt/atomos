// SPDX-License-Identifier: Apache-2.0

//! The database: styli resolved as libwacom resolves them -- aliases,
//! pairings, a tablet's groups --, each fault refused at its file and
//! line, and a device looked up as libwacom looks one up, by property over
//! any device's facts.

use proptest::prelude::*;

use super::{Error, Refusal, Unresolved, assemble, carried};
use crate::identity::{Bus, StylusId, WACOM};
use crate::stylus::{Eraser, Kind};

/// A stylus file: a pen and its eraser end, an alias of the pen, and a
/// generic pen of vendor 0.
const STYLI: &str = "\
[0x802]
Name=Grip Pen
Group=intuos4
PairedStylusIds=0x80a;
Buttons=2
Axes=Tilt;Pressure;Distance;
Type=General

[0x80a]
Name=Grip Pen Eraser
Group=intuos4
PairedStylusIds=0x802;
EraserType=Invert
Buttons=2
Axes=Tilt;Pressure;Distance;
Type=General

[0x0:0xfffff]
Name=General Pen
Group=generic-with-eraser
PairedStylusIds=0x0:0xffffe;
Buttons=2
Type=General
IsGenericStylus=true

[0x0:0xffffe]
Name=General Pen Eraser
Group=generic-with-eraser
EraserType=Invert
Type=General
IsGenericStylus=true
";

/// A second stylus file: an alias of the grip pen, with a name of its own.
const ALIASES: &str = "\
[0x56a:0x902]
AliasOf=0x802
Name=Pro Pen
Buttons=3
";

/// Three tablets: one by its identifiers on USB and Bluetooth, one by a
/// name and a unique identifier its identifiers share with another, and a
/// touch paired with the first.
const TABLETS: [(&str, &str); 4] = [
    (
        "b.tablet",
        "[Device]\nName=Pad\nDeviceMatch=usb|056a|00bc;bluetooth|056a|00bc;\nPairedID=usb|056a|0335\n\
         Styli=@intuos4;0x902;\n[Features]\nReversible=true\n",
    ),
    (
        "a.tablet",
        "[Device]\nName=Huion\nDeviceMatch=usb|256c|006d|Huion Tablet|HUION_T21j;\n\
         [Features]\nReversible=false\n",
    ),
    (
        "c.tablet",
        "[Device]\nName=Huion Other\nDeviceMatch=usb|256c|006d||HUION_T21j;usb|256c|006d|Huion Tablet;\n\
         [Features]\nStylus=false\n",
    ),
    (
        "d.tablet",
        "[Device]\nName=Plain\nDeviceMatch=usb|256c|006d;i2c|04f3|2000;\nStyli=@generic;\n",
    ),
];

/// The database of the files above.
fn database() -> super::Database {
    assemble(
        &[("wacom.stylus", STYLI), ("aliases.stylus", ALIASES)],
        &TABLETS,
    )
    .expect("assembled")
}

/// Verifies: REQ-COMPOSITOR-12. Technique: scenario (styli of two files,
/// a pairing both ways, an alias taking what it does not say, a tablet
/// naming a group and an alias, one naming no styli, one taking none, one
/// naming a group that holds none). Oracle: specification (libwacom
/// 2.20.1's `database_new_for_paths`, `libwacom_parse_stylus_keyfile`,
/// `libwacom_setup_paired_attributes` and `libwacom_parse_styli_list`).
#[test]
fn styli_resolve_as_libwacom_resolves_them() {
    let database = database();
    let ids: Vec<StylusId> = database
        .styli()
        .iter()
        .map(crate::stylus::Stylus::id)
        .collect();
    assert_eq!(
        ids,
        [
            StylusId::new(0, 0xffffe),
            StylusId::new(0, 0xfffff),
            StylusId::new(WACOM, 0x802),
            StylusId::new(WACOM, 0x80a),
            StylusId::new(WACOM, 0x902),
        ]
    );
    let pen = database.stylus(0x802).expect("the grip pen");
    assert!(pen.has_eraser(), "paired with an eraser");
    assert_eq!(pen.paired(), [StylusId::new(WACOM, 0x80a)]);
    let eraser = database.stylus(0x80a).expect("its eraser");
    assert!(!eraser.has_eraser());
    assert_eq!(eraser.eraser(), Eraser::Invert);
    let alias = database.stylus(0x902).expect("the alias");
    assert_eq!(
        (
            alias.name(),
            alias.group(),
            alias.buttons(),
            alias.kind(),
            alias.has_eraser()
        ),
        ("Pro Pen", Some("intuos4"), 3, Kind::General, true)
    );
    assert!(
        alias.axes().tilt(),
        "the axes of the stylus it is an alias of"
    );
    assert!(database.stylus(0xfffff).expect("generic").generic());
    assert_eq!(
        database.stylus(0xffffe).map(|stylus| stylus.id().vendor()),
        Some(0)
    );
    assert_eq!(database.stylus(0x1234), None);
    assert_eq!(database.stylus_of(StylusId::new(1, 0x802)), None);
    let files: Vec<&str> = database
        .tablets()
        .iter()
        .map(crate::tablet::Tablet::file)
        .collect();
    assert_eq!(files, ["a.tablet", "b.tablet", "c.tablet", "d.tablet"]);
    let pad = &database.tablets()[1];
    assert_eq!(
        pad.styli(),
        [
            StylusId::new(WACOM, 0x802),
            StylusId::new(WACOM, 0x80a),
            StylusId::new(WACOM, 0x902)
        ],
        "the alias of its group and named, once"
    );
    assert_eq!(
        database.tablets()[0].styli(),
        [StylusId::new(0, 0xffffe), StylusId::new(0, 0xfffff)],
        "libwacom's two fallbacks"
    );
    assert_eq!(
        database.tablets()[2].styli(),
        [],
        "a tablet that takes none"
    );
    assert_eq!(
        database.tablets()[3].styli(),
        [],
        "a group that holds none gives none"
    );
}

/// Verifies: REQ-COMPOSITOR-13. Technique: decision-table (a device of
/// the bus, of no bus named, of a name and a unique identifier, of the
/// unique identifier alone, of the name alone, of neither, of a `UCLogic`
/// firmware's unique identifier, and of nothing known; a touchpad by its
/// tablet's identifiers and by a pairing). Oracle: specification (libwacom
/// 2.20.1's `libwacom_new_from_builder` and `parse_uniq`, and libinput
/// 1.33.1's `tp_init_left_handed`).
#[test]
fn a_device_is_found_as_libwacom_finds_it() {
    let database = database();
    let found = |bus, vendor, product, name, uniq| {
        database
            .tablet(bus, vendor, product, name, uniq)
            .map(|tablet| tablet.file().to_owned())
    };
    let some = |file: &str| Some(file.to_owned());
    assert_eq!(
        found(Some(Bus::Usb), WACOM, 0x00bc, Some("Any"), None),
        some("b.tablet")
    );
    assert_eq!(
        found(Some(Bus::Bluetooth), WACOM, 0x00bc, None, None),
        some("b.tablet")
    );
    assert_eq!(found(Some(Bus::I2c), WACOM, 0x00bc, None, None), None);
    assert_eq!(found(None, WACOM, 0x00bc, None, None), some("b.tablet"));
    assert_eq!(
        found(None, 0x04f3, 0x2000, None, None),
        some("d.tablet"),
        "I2C, of every bus"
    );
    assert_eq!(
        found(
            Some(Bus::Usb),
            0x256c,
            0x006d,
            Some("Huion Tablet"),
            Some("HUION_T21j_221221")
        ),
        some("a.tablet"),
        "a name and a unique identifier, the firmware's version left"
    );
    assert_eq!(
        found(
            Some(Bus::Usb),
            0x256c,
            0x006d,
            Some("Other"),
            Some("HUION_T21j")
        ),
        some("c.tablet"),
        "the unique identifier alone"
    );
    assert_eq!(
        found(
            Some(Bus::Usb),
            0x256c,
            0x006d,
            Some("Huion Tablet"),
            Some("ELSE_x")
        ),
        some("c.tablet"),
        "the name alone"
    );
    assert_eq!(
        found(Some(Bus::Usb), 0x256c, 0x006d, Some("Else"), Some("")),
        some("d.tablet"),
        "neither, an empty unique identifier none"
    );
    assert_eq!(
        database
            .by_identifiers(0x256c, 0x006d)
            .map(crate::tablet::Tablet::file),
        Some("d.tablet")
    );
    assert_eq!(database.by_identifiers(1, 2), None);
    assert_eq!(
        database
            .of_touchpad(WACOM, 0x00bc)
            .map(crate::tablet::Tablet::file),
        Some("b.tablet")
    );
    assert_eq!(
        database
            .of_touchpad(WACOM, 0x0335)
            .map(crate::tablet::Tablet::file),
        Some("b.tablet")
    );
    assert_eq!(database.of_touchpad(WACOM, 0x0336), None);
}

/// Verifies: REQ-COMPOSITOR-13. Technique: partition (a touchpad paired
/// with two tablets, the later file's first in libwacom's list; one of
/// another tablet's identifiers). Oracle: specification (libinput 1.33.1's
/// `tp_init_left_handed` over libwacom 2.20.1's
/// `libwacom_list_devices_from_database`, sorted by `device_compare`).
#[test]
fn a_touchpad_s_tablet_is_the_first_libwacom_lists() {
    let paired = |name: &str, product: &str| {
        format!(
            "[Device]\nName={name}\nDeviceMatch=usb|0002|{product}|{name}\nPairedID=usb|0009|0009\n\
             [Features]\nStylus=false\n"
        )
    };
    let (later, first) = (paired("Z", "0001"), paired("A", "0001"));
    let other = paired("B", "0000");
    let database = assemble(
        &[("s.stylus", PEN)],
        &[("a.tablet", &later), ("b.tablet", &first)],
    )
    .expect("assembled");
    let found = database.of_touchpad(9, 9).map(crate::tablet::Tablet::file);
    assert_eq!(
        found,
        Some("b.tablet"),
        "by its name, its identifiers the same"
    );
    let database = assemble(
        &[("s.stylus", PEN)],
        &[("a.tablet", &later), ("c.tablet", &other)],
    )
    .expect("assembled");
    let found = database.of_touchpad(9, 9).map(crate::tablet::Tablet::file);
    assert_eq!(found, Some("c.tablet"), "by its product first");
}

/// Verifies: REQ-COMPOSITOR-13. Technique: partition (the kernel's bus
/// types of USB and I2C, 0, and another, on a serial port and not; a
/// device found by its node, and one by its identifiers alone). Oracle:
/// specification (libinput 1.33.1's `tablet_init` lookup: libwacom
/// 2.20.1's `libwacom_new_from_path` over `get_bus_vid_pid` and
/// `get_bus`, then `libwacom_new_from_usbid`).
#[test]
fn a_device_is_taken_for_the_tablet_libinput_takes_it_for() {
    let database = database();
    let found = |bus_type, serial_port| {
        database
            .of_device(
                bus_type,
                serial_port,
                0x256c,
                0x006d,
                Some("Huion Tablet"),
                Some("HUION_T21j"),
            )
            .map(crate::tablet::Tablet::file)
    };
    assert_eq!(found(0x03, false), Some("a.tablet"), "by its node on USB");
    assert_eq!(
        found(0, false),
        Some("a.tablet"),
        "by its node on every bus"
    );
    assert_eq!(
        found(0x18, false),
        Some("d.tablet"),
        "none on I2C: by its identifiers"
    );
    assert_eq!(
        found(0x11, false),
        Some("d.tablet"),
        "no node of another bus"
    );
    assert_eq!(
        found(0x13, true),
        Some("d.tablet"),
        "on a serial port none of 0 and 0: by its identifiers"
    );
}

/// Verifies: REQ-COMPOSITOR-13. Technique: partition (the kernel's bus
/// type of RS-232 on a serial port and not, and of USB on one). Oracle:
/// specification (libwacom 2.20.1's `get_bus`, which takes a device of a
/// `tty` or `serio` parent for the serial bus, and `get_device_info`,
/// which gives it the identifiers 0 and 0).
#[test]
fn a_device_on_a_serial_port_is_the_serial_tablet_of_no_identifiers() {
    let database = carried();
    let found = |bus_type, serial_port| {
        database
            .of_device(bus_type, serial_port, 0x0f0f, 0x0f0f, None, None)
            .map(crate::tablet::Tablet::file)
    };
    assert_eq!(found(0x13, true), Some("serial-wacf004.tablet"));
    assert_eq!(found(0x13, false), None, "no node, and no identifiers");
    assert_eq!(
        found(0x03, true),
        None,
        "a bus the kernel names is read as named"
    );
}

/// A stylus file's one pen.
const PEN: &str = "[0x1]\nName=a\nType=General\n";

/// A tablet file of the pen.
const TABLET: [(&str, &str); 1] = [(
    "t.tablet",
    "[Device]\nName=T\nDeviceMatch=usb|0001|0001\nStyli=0x1\n",
)];

/// What the files `styli` and `tablets` are refused by.
fn refused(styli: &[(&str, &str)], tablets: &[(&str, &str)]) -> Error {
    assemble(styli, tablets).expect_err("refused")
}

/// Verifies: REQ-COMPOSITOR-12. Technique: decision-table (no files of a
/// kind, and a file that does not read of each kind). Oracle:
/// specification (what fails libwacom 2.20.1's database), each refused at
/// its file.
#[test]
fn no_files_and_a_file_that_does_not_read_are_refused_at_the_file() {
    let (pen, tablet) = (PEN, TABLET);
    assert_eq!(
        refused(&[], &tablet),
        Error {
            file: String::new(),
            refusal: Refusal::Empty("stylus")
        }
    );
    assert_eq!(
        refused(&[("s.stylus", pen)], &[]),
        Error {
            file: String::new(),
            refusal: Refusal::Empty("tablet")
        }
    );
    assert!(matches!(
        refused(&[("s.stylus", "[x]\n")], &tablet),
        Error { file, refusal: Refusal::Stylus(_) } if file == "s.stylus"
    ));
    assert!(matches!(
        refused(&[("s.stylus", pen)], &[("t.tablet", "[Device]\n")]),
        Error { file, refusal: Refusal::Tablet(_) } if file == "t.tablet"
    ));
}

/// Verifies: REQ-COMPOSITOR-12. Technique: decision-table (a stylus twice,
/// an alias of none and of an alias, a pairing with none, an alias of
/// another vendor's stylus that pairs it with Wacom's, a tablet's
/// stylus of none, a match two tablets give). Oracle: specification (what
/// libwacom 2.20.1 warns of, passes over or fails the database for), each
/// refused at its file and line.
#[test]
fn every_fault_between_files_is_refused_at_its_file_and_line() {
    let (pen, tablet) = (PEN, TABLET);
    let unresolved = |file: &str, line, unresolved| Error {
        file: file.to_owned(),
        refusal: Refusal::Unresolved { line, unresolved },
    };
    assert_eq!(
        refused(
            &[
                ("s.stylus", pen),
                ("u.stylus", "\n[0x1]\nName=b\nType=Puck\n")
            ],
            &tablet
        ),
        unresolved(
            "u.stylus",
            2,
            Unresolved::StylusTwice(StylusId::new(WACOM, 1))
        )
    );
    assert_eq!(
        refused(
            &[("s.stylus", &format!("{pen}[0x2]\nAliasOf=0x3\n"))],
            &tablet
        ),
        unresolved("s.stylus", 4, Unresolved::Alias(StylusId::new(WACOM, 3)))
    );
    assert_eq!(
        refused(
            &[(
                "s.stylus",
                &format!("{pen}[0x2]\nAliasOf=0x1\n[0x3]\nAliasOf=0x2\n")
            )],
            &tablet
        ),
        unresolved("s.stylus", 6, Unresolved::Alias(StylusId::new(WACOM, 2)))
    );
    assert_eq!(
        refused(
            &[(
                "s.stylus",
                "[0x1]\nName=a\nType=General\nPairedStylusIds=0x9\n"
            )],
            &tablet
        ),
        unresolved("s.stylus", 1, Unresolved::Paired(StylusId::new(WACOM, 9)))
    );
    let generic = "[0x0:0x5]\nName=g\nType=General\nPairedStylusIds=0x0:0x6;\n\
                   [0x0:0x6]\nName=e\nType=General\nEraserType=Invert\n[0x0:0x7]\nAliasOf=0x0:0x5\n";
    assert_eq!(
        refused(&[("s.stylus", generic)], &tablet),
        unresolved("s.stylus", 9, Unresolved::Paired(StylusId::new(WACOM, 6))),
        "an alias's pairing passed on as Wacom's, as libwacom passes it"
    );
    assert_eq!(
        refused(
            &[("s.stylus", pen)],
            &[(
                "t.tablet",
                "[Device]\nName=T\nDeviceMatch=usb|0001|0001\nStyli=0x2\n"
            )]
        ),
        unresolved("t.tablet", 4, Unresolved::Stylus(StylusId::new(WACOM, 2)))
    );
    assert_eq!(
        refused(
            &[("s.stylus", pen)],
            &[
                (
                    "t.tablet",
                    "[Device]\nName=T\nDeviceMatch=usb|0001|0001\n[Features]\nStylus=false\n"
                ),
                (
                    "u.tablet",
                    "[Device]\nName=U\nDeviceMatch=usb|0001|0001\n[Features]\nStylus=false\n"
                ),
            ]
        ),
        unresolved(
            "u.tablet",
            3,
            Unresolved::MatchTwice {
                matched: "usb|0001|0001".to_owned(),
                first: "t.tablet".to_owned()
            }
        )
    );
    assert_eq!(
        unresolved("u.tablet", 1, Unresolved::Stylus(StylusId::new(WACOM, 2))).to_string(),
        "u.tablet: line 1: the stylus 0x56a:0x2 is none"
    );
}

/// Verifies: REQ-COMPOSITOR-12. Technique: scenario (the database atomos
/// carries). Oracle: reference (libwacom 2.20.1's release: its Intuos4
/// 6x9, `wacom-intuos4-6x9.tablet`).
#[test]
fn the_carried_database_knows_the_release_s_tablets() {
    let tablet = carried()
        .tablet(Some(Bus::Usb), WACOM, 0x00b9, None, None)
        .expect("the Intuos4 6x9");
    assert_eq!(tablet.name(), "Wacom Intuos4 6x9");
    assert_eq!(tablet.model(), Some("PTK-640"));
    assert_eq!(tablet.buttons().len(), 9);
    assert_eq!(carried().tablets().len(), 636);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-COMPOSITOR-13. Technique: property (any device's
    /// identifiers, name and unique identifier). Oracle: invariant (what is
    /// found has a match of the device's identifiers, on its bus where it
    /// is named; a device a match of neither name nor unique identifier
    /// holds is found).
    #[test]
    fn what_is_found_is_matched_by_the_device_s_identifiers(
        usb in any::<bool>(),
        vendor in prop::sample::select(vec![WACOM, 0x256c, 0x04f3, 0x0001]),
        product in prop::sample::select(vec![0x00bc, 0x006d, 0x2000, 0x0335, 0x0001]),
        name in prop::option::of("[A-Za-z ]{0,12}"),
        uniq in prop::option::of("[A-Za-z_0-9]{0,12}"),
    ) {
        let database = database();
        let bus = usb.then_some(Bus::Usb);
        let of_device = |each: &crate::identity::Match| {
            each.vendor() == vendor
                && each.product() == product
                && bus.is_none_or(|bus| each.bus() == Some(bus))
        };
        let found = database.tablet(bus, vendor, product, name.as_deref(), uniq.as_deref());
        let matched = found.is_some_and(|tablet| tablet.matches().iter().any(of_device));
        let plain = database.tablets().iter().any(|tablet| {
            tablet
                .matches()
                .iter()
                .any(|each| of_device(each) && each.name().is_none() && each.uniq().is_none())
        });
        prop_assert_eq!(found.is_some(), matched, "what is found has a match of the device");
        prop_assert!(found.is_some() || !plain, "a device of a match without a name is found");
    }
}
