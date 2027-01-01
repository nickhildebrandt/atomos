// SPDX-License-Identifier: Apache-2.0

//! Whether a device is part of the machine, over the places the kernel
//! gives the devices a person meets: the machine's own supplies and input
//! beside those of a device plugged in, tunnelled, paired or injected.

use std::io::ErrorKind;
use std::path::Path;

use atomos_device_place::laying::{self, ACPI_ADAPTER, ACPI_BATTERY, ONE_WIRE_GAUGE, Step};
use atomos_device_place::{Error, fixed_in_the_machine, part_of_the_machine};
use atomos_testkit::decision_table::{Condition, judge};
use proptest::prelude::*;

/// A test's sysfs, removed when the test ends (§5d rule 31).
fn sys() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("place-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a test's directory")
}

/// The xHCI controller on the PCI root, and its root hub.
const CONTROLLER: [Step<'static>; 3] = [
    Step::bare("pci0000:00"),
    Step::of("0000:00:14.0", "bus/pci"),
    Step {
        name: "usb1",
        subsystem: Some("bus/usb"),
        files: &[(
            "uevent",
            "MAJOR=189\nMINOR=0\nDEVTYPE=usb_device\nDRIVER=usb\n",
        )],
    },
];

/// A USB device at `name`, its `files` saying its type and its port.
const fn usb_device<'a>(name: &'a str, files: &'a [(&'a str, &'a str)]) -> Step<'a> {
    Step {
        name,
        subsystem: Some("bus/usb"),
        files,
    }
}

/// A USB device's files on a port a person plugs into.
const HOTPLUG: &[(&str, &str)] = &[
    (
        "uevent",
        "MAJOR=189\nMINOR=3\nDEVTYPE=usb_device\nDRIVER=usb\n",
    ),
    ("port/connect_type", "hotplug\n"),
    ("removable", "removable\n"),
];

/// A USB device's files on a port the firmware calls hard-wired, the
/// device fixed there.
const HARDWIRED: &[(&str, &str)] = &[
    (
        "uevent",
        "MAJOR=189\nMINOR=9\nDEVTYPE=usb_device\nDRIVER=usb\n",
    ),
    ("port/connect_type", "hardwired\n"),
    ("removable", "fixed\n"),
];

/// A USB interface, which a driver binds.
const fn interface(name: &str) -> Step<'_> {
    Step {
        name,
        subsystem: Some("bus/usb"),
        files: &[("uevent", "DEVTYPE=usb_interface\nDRIVER=usbhid\n")],
    }
}

/// The USB device `device` on the controller, its files `files`, its
/// interface `bound` and a HID device `hid` below it.
fn on_usb<'a>(
    (device, files): (&'a str, &'a [(&'a str, &'a str)]),
    bound: &'a str,
    hid: &'a str,
) -> Vec<Step<'a>> {
    let mut steps = CONTROLLER.to_vec();
    steps.extend([
        usb_device(device, files),
        interface(bound),
        Step::of(hid, "bus/hid"),
    ]);
    steps
}

/// The Bluetooth controller on a hard-wired USB port, a connection of it
/// and a HID device paired over it.
fn over_bluetooth(hid: &str) -> Vec<Step<'_>> {
    let mut steps = CONTROLLER.to_vec();
    steps.extend([
        usb_device("1-10", HARDWIRED),
        interface("1-10:1.0"),
        Step::bare("bluetooth"),
        Step::of("hci0", "class/bluetooth"),
        Step::of("hci0:256", "class/bluetooth"),
        Step::of(hid, "bus/hid"),
    ]);
    steps
}

/// What the fact says of the supply `name` laid below `steps`.
fn supply(sys: &Path, name: &str, steps: &[Step<'_>]) -> Result<(), Error> {
    laying::member(sys, "power_supply", name, steps).expect("laid");
    part_of_the_machine(
        sys,
        &sys.join("class/power_supply").join(name).join("device"),
    )
}

/// What the fact says of the input device `name` laid below `steps`.
fn input(sys: &Path, name: &str, steps: &[Step<'_>]) -> Result<(), Error> {
    laying::member(sys, "input", name, steps).expect("laid");
    part_of_the_machine(sys, &sys.join("class/input").join(name))
}

/// `judged`'s reason, said.
fn why(judged: Result<(), Error>) -> Result<(), String> {
    judged.map_err(|error| atomos_error::said(&error))
}

/// Verifies: REQ-POWER-26 (only supplies the firmware places count; the
/// finding attack-r70-1). Technique: partition over the places the kernel
/// gives a power supply, each laid as the kernel lays it -- the 1-Wire
/// gauge of the finding, the ACPI battery and adapter of the test laptop
/// (its capture of 2026-12-30), a battery and an adapter below a USB
/// device on a port a person plugs into and on one hard-wired, a supply
/// of no parent, a battery below a removable PCI device and one paired
/// over Bluetooth, and UCSI's supply on the platform bus. Oracle: decision
/// 0202 as amended 2027-01-01 and decision 0310's "fixed in the machine".
#[test]
fn only_a_supply_the_firmware_places_is_part_of_the_machine() {
    let sys = sys();
    let sys = sys.path();
    assert_eq!(
        why(supply(sys, "ds2760-battery.0", ONE_WIRE_GAUGE)),
        Err("it hangs from w1_bus_master1, which no firmware places in the machine".to_owned())
    );
    assert_eq!(why(supply(sys, "BAT0", ACPI_BATTERY)), Ok(()));
    assert_eq!(why(supply(sys, "AC", ACPI_ADAPTER)), Ok(()));
    let plugged = on_usb(("1-2", HOTPLUG), "1-2:1.0", "0003:0764:0501.0001");
    assert_eq!(
        why(supply(sys, "hid-0764-battery", &plugged)),
        Err("it is below the USB device 1-2, which is not fixed in the machine".to_owned())
    );
    assert_eq!(
        why(supply(sys, "usb-mains", &plugged)),
        Err("it is below the USB device 1-2, which is not fixed in the machine".to_owned())
    );
    let built_in = on_usb(("1-7", HARDWIRED), "1-7:1.0", "0003:0764:0501.0002");
    assert_eq!(why(supply(sys, "hid-built-in-battery", &built_in)), Ok(()));
    laying::unparented(sys, "power_supply", "test_battery").expect("laid");
    assert_eq!(
        why(part_of_the_machine(
            sys,
            &sys.join("class/power_supply/test_battery/device")
        )),
        Err("it is linked to no device".to_owned())
    );
    assert_eq!(
        why(part_of_the_machine(
            sys,
            &sys.join("class/power_supply/test_battery")
        )),
        Err("it hangs from virtual, which no firmware places in the machine".to_owned())
    );
    let tunnelled = [
        Step::bare("pci0000:00"),
        Step::of("0000:00:07.0", "bus/pci"),
        Step {
            name: "0000:05:00.0",
            subsystem: Some("bus/pci"),
            files: &[("removable", "removable\n")],
        },
    ];
    assert_eq!(
        why(supply(sys, "dock-battery", &tunnelled)),
        Err(
            "it is below the PCI device 0000:05:00.0, which can be removed from the machine"
                .to_owned()
        )
    );
    assert_eq!(
        why(supply(
            sys,
            "hid-paired-battery",
            &over_bluetooth("0005:046D:B01A.0003")
        )),
        Err("it is below the Bluetooth device hci0".to_owned())
    );
    let ucsi = [
        Step::bare("platform"),
        Step::of("USBC000:00", "bus/platform"),
    ];
    assert_eq!(
        why(supply(sys, "ucsi-source-psy-USBC000:001", &ucsi)),
        Ok(())
    );
}

/// Verifies: the one fact of input devices that 04-lockedinput's item 4
/// judges keys by (D-20261229-2358-3, D-20261230-0028-2). Technique:
/// partition over the places the kernel gives an input device -- the
/// laptop's keyboard behind the i8042 controller, the ACPI power button, a
/// USB keyboard on a port a person plugs into, input a remote desktop
/// injects through `uinput`, and a keyboard paired over Bluetooth. Oracle:
/// only the first two are part of the machine.
#[test]
fn only_the_machine_s_own_input_is_part_of_the_machine() {
    let sys = sys();
    let sys = sys.path();
    let keyboard = [
        Step::bare("platform"),
        Step::of("i8042", "bus/platform"),
        Step::of("serio0", "bus/serio"),
    ];
    assert_eq!(why(input(sys, "input3", &keyboard)), Ok(()));
    let button = [
        Step::of("LNXSYSTM:00", "bus/acpi"),
        Step::of("LNXPWRBN:00", "bus/acpi"),
    ];
    assert_eq!(why(input(sys, "input0", &button)), Ok(()));
    assert_eq!(
        why(input(
            sys,
            "input20",
            &on_usb(("1-2", HOTPLUG), "1-2:1.1", "0003:046D:C31C.0004")
        )),
        Err("it is below the USB device 1-2, which is not fixed in the machine".to_owned())
    );
    laying::unparented(sys, "input", "input30").expect("laid");
    assert_eq!(
        why(part_of_the_machine(sys, &sys.join("class/input/input30"))),
        Err("it hangs from virtual, which no firmware places in the machine".to_owned())
    );
    assert_eq!(
        why(input(
            sys,
            "input40",
            &over_bluetooth("0005:05AC:0256.0005")
        )),
        Err("it is below the Bluetooth device hci0".to_owned())
    );
}

/// Verifies: the fact's own bounds. Technique: error guessing -- a USB
/// device that says nothing of its port, a file of the way that does not
/// read, and a link that leads out of the root. Oracle: what cannot be
/// read is no part of the machine, said with its place.
#[test]
fn what_cannot_be_read_is_no_part_of_the_machine() {
    let sys = sys();
    let sys = sys.path();
    let silent: &[(&str, &str)] = &[("uevent", "DEVTYPE=usb_device\n"), ("removable", "fixed\n")];
    assert_eq!(
        why(supply(
            sys,
            "quiet",
            &on_usb(("1-3", silent), "1-3:1.0", "0003:0764:0501.0006")
        )),
        Err("it is below the USB device 1-3, which is not fixed in the machine".to_owned())
    );
    let unreadable = [
        Step::bare("pci0000:00"),
        Step::of("0000:00:1c.0", "bus/pci"),
    ];
    let device = laying::laid(sys, &unreadable).expect("laid");
    std::fs::create_dir_all(device.join("removable")).expect("a directory where a file was");
    match supply(sys, "odd", &unreadable) {
        Err(Error::Unread { place, source }) => {
            assert!(
                place.ends_with("devices/pci0000:00/0000:00:1c.0/removable"),
                "{place}"
            );
            assert_eq!(source.kind(), ErrorKind::IsADirectory);
        }
        judged => panic!("the place read: {}", why(judged).err().unwrap_or_default()),
    }
    let outside = sys.join("elsewhere");
    std::fs::create_dir_all(&outside).expect("made");
    let said = why(part_of_the_machine(sys, &outside))
        .err()
        .unwrap_or_default();
    assert!(
        said.starts_with("it hangs from /")
            && said.ends_with("/elsewhere, which no firmware places in the machine"),
        "{said}"
    );
    assert!(matches!(
        part_of_the_machine(&sys.join("absent"), &outside),
        Err(Error::Unread { .. })
    ));
}

/// Verifies: decision 0310's "fixed in the machine", which PID 1 admits a
/// USB device by, a critical decision (§7a rules 11 and 12). Technique:
/// decision table judged whole by the testkit's judge -- each file's words
/// the kernel writes (`drivers/usb/core/port.c`, `drivers/base/core.c`)
/// and its absence --, a pair of rules for each condition. Oracle: the
/// decision: a hard-wired port and a fixed device, both.
#[test]
fn a_usb_device_is_fixed_in_the_machine_only_on_a_hard_wired_port_and_fixed_there() {
    const CONNECT_TYPES: [Option<&[u8]>; 5] = [
        Some(b"hardwired\n"),
        Some(b"hotplug\n"),
        Some(b"not used\n"),
        Some(b"unknown\n"),
        None,
    ];
    const REMOVABLE: [Option<&[u8]>; 4] = [
        Some(b"fixed\n"),
        Some(b"removable\n"),
        Some(b"unknown\n"),
        None,
    ];
    let conditions = [
        Condition {
            name: "the port's connect_type",
            levels: &["hardwired", "hotplug", "not used", "unknown", "none"],
        },
        Condition {
            name: "the device's removable",
            levels: &["fixed", "removable", "unknown", "none"],
        },
    ];
    let judged = judge(
        &conditions,
        |rule| fixed_in_the_machine(CONNECT_TYPES[rule[0]], REMOVABLE[rule[1]]),
        |rule| rule[0] == 0 && rule[1] == 0,
    )
    .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
    assert_eq!(judged.rules(), 20);
    if let Err(undecided) = judged.pairs() {
        panic!("{}", atomos_error::said(&undecided));
    }
}

/// Verifies: the USB condition of the fact, a critical decision (§7a rules
/// 11 and 12). Technique: decision table judged whole by the testkit's
/// judge -- what the device is, what it hangs from and its port --, each
/// rule laid as the kernel lays it, a pair of rules for each condition.
/// Oracle: the crate's `//!`: a USB device below another is part of the
/// machine only where it is fixed in it; a root hub, hanging from its
/// controller, is the controller's; an interface, and what hangs below it,
/// are judged by their device.
#[test]
fn a_usb_device_below_another_counts_only_where_fixed_in_the_machine() {
    let sys = sys();
    let names: Vec<String> = (0..12).map(|rule| format!("d{rule}")).collect();
    let mut fresh = names.iter();
    let conditions = [
        Condition {
            name: "the device",
            levels: &["a USB device", "a USB interface", "a HID device"],
        },
        Condition {
            name: "its parent",
            levels: &["a USB device", "the controller"],
        },
        Condition {
            name: "its port",
            levels: &["hard-wired and fixed", "one a person plugs into"],
        },
    ];
    let judged = judge(
        &conditions,
        |rule| {
            let name = fresh.next().expect("a name for each rule");
            let device = match rule[0] {
                0 => usb_device(name, [HARDWIRED, HOTPLUG][rule[2]]),
                1 => interface(name),
                _ => Step::of(name, "bus/hid"),
            };
            let mut steps = CONTROLLER[..[3, 2][rule[1]]].to_vec();
            steps.push(device);
            let laid = laying::laid(sys.path(), &steps).expect("laid");
            part_of_the_machine(sys.path(), &laid).is_ok()
        },
        |rule| !(rule[0] == 0 && rule[1] == 0 && rule[2] == 1),
    )
    .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
    assert_eq!(judged.rules(), 12);
    if let Err(undecided) = judged.pairs() {
        panic!("{}", atomos_error::said(&undecided));
    }
}

/// Verifies: every kind of failure the fact's reads can meet is said as
/// the place that did not read. Technique: fault injection, one per read --
/// the link through a file, the root with no `devices`, a loop of links, a
/// `subsystem` that is no link, and a USB device whose `uevent`, port and
/// `removable` are directories. Oracle: [`Error::Unread`] naming the place.
#[test]
fn every_read_that_fails_is_said_with_its_place() {
    let sys = sys();
    let sys = sys.path();
    let unread = |judged: Result<(), Error>| match judged {
        Err(Error::Unread { place, source }) => (place, source.kind()),
        judged => panic!("read: {}", why(judged).err().unwrap_or_default()),
    };
    // A link looked up through a file: ENOTDIR.
    std::fs::create_dir_all(sys.join("devices")).expect("made");
    std::fs::write(sys.join("file"), "").expect("written");
    let (place, kind) = unread(part_of_the_machine(sys, &sys.join("file/device")));
    assert!(
        place.ends_with("file/device") && kind == ErrorKind::NotADirectory,
        "{place} {kind:?}"
    );
    // A root with no `devices`: ENOENT.
    let bare = sys.join("bare");
    std::fs::create_dir_all(&bare).expect("made");
    let (place, kind) = unread(part_of_the_machine(&bare, &sys.join("file")));
    assert!(
        place.ends_with("bare/devices") && kind == ErrorKind::NotFound,
        "{place} {kind:?}"
    );
    // A loop of links: ELOOP.
    std::os::unix::fs::symlink("loop", sys.join("loop")).expect("linked");
    let (place, kind) = unread(part_of_the_machine(sys, &sys.join("loop")));
    assert!(
        // The kind ELOOP maps to has no stable name yet (`io_error_more`).
        place.ends_with("/loop") && format!("{kind:?}") == "FilesystemLoop",
        "{place} {kind:?}"
    );
    // A `subsystem` that is no link: EINVAL.
    let device = laying::laid(sys, &[Step::bare("platform"), Step::bare("odd")]).expect("laid");
    std::fs::create_dir_all(device.join("subsystem")).expect("made");
    let (place, kind) = unread(part_of_the_machine(sys, &device));
    assert!(
        place.ends_with("odd/subsystem") && kind == ErrorKind::InvalidInput,
        "{place} {kind:?}"
    );
    // A USB device's files that do not read: EISDIR, each.
    for file in ["uevent", "port/connect_type", "removable"] {
        let name = format!("1-{}", file.len());
        let mut steps = CONTROLLER.to_vec();
        steps.push(usb_device(&name, HARDWIRED));
        let device = laying::laid(sys, &steps).expect("laid");
        std::fs::remove_file(device.join(file)).expect("removed");
        std::fs::create_dir_all(device.join(file)).expect("made");
        let (place, kind) = unread(part_of_the_machine(sys, &device));
        assert!(
            place.ends_with(&format!("{name}/{file}")) && kind == ErrorKind::IsADirectory,
            "{place} {kind:?}"
        );
    }
}

/// Verifies: the laying of a class device refuses what stands where its
/// link is to be, so that a test that wrote a class device's file before
/// it laid the device learns it at once, and lays the same place twice
/// alike. Technique: error guessing -- the same supply laid again at its
/// place, at another, and over a directory. Oracle: `laying::member`'s
/// contract: kept, then `AlreadyExists` naming the link, each.
#[test]
fn a_class_device_laid_over_something_else_is_refused() {
    let sys = sys();
    let sys = sys.path();
    let laid = laying::member(sys, "power_supply", "BAT0", ACPI_BATTERY).expect("laid");
    assert_eq!(
        laying::member(sys, "power_supply", "BAT0", ACPI_BATTERY).expect("laid again"),
        laid
    );
    let class = sys.join("class/power_supply/BAT0");
    let refused =
        laying::member(sys, "power_supply", "BAT0", ACPI_ADAPTER).expect_err("another place");
    assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "{} is there already, and no link to \
             ../../devices/platform/ACPI0003:00/power_supply/BAT0",
            class.display()
        )
    );
    std::fs::create_dir_all(sys.join("class/power_supply/AC")).expect("made");
    let refused = laying::member(sys, "power_supply", "AC", ACPI_ADAPTER).expect_err("a directory");
    assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
}

/// Verifies: the tops the firmware describes, each alone. Technique:
/// decision table of the top of `/sys/devices` judged whole, one device
/// below each, and a pair of rules for it (§7a rule 12). Oracle:
/// a PCI root, the platform bus, the ACPI namespace and the Plug and Play
/// bus are the firmware's; `virtual`, a 1-Wire master, `system` and the
/// root itself are not.
#[test]
fn only_the_tops_the_firmware_describes_place_a_device() {
    const TOPS: [&str; 7] = [
        "pci0000:00",
        "platform",
        "LNXSYSTM:00",
        "pnp0",
        "virtual",
        "w1_bus_master1",
        "system",
    ];
    let sys = sys();
    let sys = sys.path();
    let conditions = [Condition {
        name: "the top",
        levels: &TOPS,
    }];
    let judged = judge(
        &conditions,
        |rule| {
            let device =
                laying::laid(sys, &[Step::bare(TOPS[rule[0]]), Step::bare("below")]).expect("laid");
            part_of_the_machine(sys, &device).is_ok()
        },
        |rule| rule[0] < 4,
    )
    .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
    assert_eq!(judged.rules(), 7);
    if let Err(undecided) = judged.pairs() {
        panic!("{}", atomos_error::said(&undecided));
    }
    assert_eq!(
        why(part_of_the_machine(sys, &sys.join("devices"))),
        Err("it hangs from devices, which no firmware places in the machine".to_owned())
    );
    // A PCI device that says it is fixed, or does not know, is placed.
    for said in ["fixed\n", "unknown\n"] {
        let steps = [
            Step::bare("pci0000:00"),
            Step {
                name: "0000:00:1d.0",
                subsystem: Some("bus/pci"),
                files: &[("removable", said)],
            },
        ];
        let device = laying::laid(sys, &steps).expect("laid");
        assert!(part_of_the_machine(sys, &device).is_ok(), "{said}");
    }
}

/// A device on a generated way down below a top, as the property lays it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A PCI device that says nothing of being removable.
    Pci,
    /// A PCI device behind a tunnel: removable.
    Tunnelled,
    /// A USB device on a port a person plugs into.
    Plugged,
    /// A USB device on a hard-wired port, fixed there.
    Wired,
    /// A USB device that says nothing of its port.
    Silent,
    /// A USB interface.
    Interface,
    /// A Bluetooth controller or connection.
    Bluetooth,
    /// A device of another subsystem (HID, I2C, input).
    Other,
    /// A directory of no subsystem (a class's glue directory).
    Glue,
}

/// The step `kind` lays, named `name`.
fn step(kind: Kind, name: &str) -> Step<'_> {
    match kind {
        Kind::Pci => Step::of(name, "bus/pci"),
        Kind::Tunnelled => Step {
            name,
            subsystem: Some("bus/pci"),
            files: &[("removable", "removable\n")],
        },
        Kind::Plugged => usb_device(name, HOTPLUG),
        Kind::Wired => usb_device(name, HARDWIRED),
        Kind::Silent => usb_device(name, &[("uevent", "DEVTYPE=usb_device\n")]),
        Kind::Interface => interface(name),
        Kind::Bluetooth => Step::of(name, "class/bluetooth"),
        Kind::Other => Step::of(name, "bus/hid"),
        Kind::Glue => Step::bare(name),
    }
}

/// The model's answer for a device at the end of `kinds` below `top`: the
/// index of the first device that leaves it out, and how; none where it
/// is part of the machine. A USB device whose parent is no USB device is
/// a root hub, its controller's.
fn modelled(top: &str, kinds: &[Kind]) -> Option<(usize, &'static str)> {
    if !["pci0000:00", "platform", "LNXSYSTM:00", "pnp0"].contains(&top) {
        return Some((0, "unplaced"));
    }
    let mut parent_usb_device = false;
    for (index, kind) in kinds.iter().enumerate() {
        let usb_device = matches!(kind, Kind::Plugged | Kind::Wired | Kind::Silent);
        match kind {
            Kind::Plugged | Kind::Silent if parent_usb_device => return Some((index, "pluggable")),
            Kind::Tunnelled => return Some((index, "removable")),
            Kind::Bluetooth => return Some((index, "wireless")),
            _ => {}
        }
        parent_usb_device = usb_device;
    }
    None
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-POWER-26's fact over every way down the kernel can
    /// lay. Technique: property against a model -- a top and up to six
    /// devices of nine kinds laid below it, the fact read of the last.
    /// Oracle: the model of the three conditions (the crate's `//!`),
    /// written over the kinds, not the tree: the first device that leaves
    /// it out, and how.
    #[test]
    fn the_fact_is_the_model_s_on_every_way_down(
        top in prop::sample::select(vec![
            "pci0000:00", "platform", "LNXSYSTM:00", "pnp0", "virtual", "w1_bus_master1",
        ]),
        kinds in prop::collection::vec(
            prop::sample::select(vec![
                Kind::Pci, Kind::Tunnelled, Kind::Plugged, Kind::Wired, Kind::Silent,
                Kind::Interface, Kind::Bluetooth, Kind::Other, Kind::Glue,
            ]),
            0..6,
        ),
    ) {
        let sys = sys();
        let names: Vec<String> = (0..kinds.len()).map(|index| format!("d{index}")).collect();
        let mut steps = vec![Step::bare(top)];
        steps.extend(kinds.iter().zip(&names).map(|(kind, name)| step(*kind, name)));
        let device = laying::laid(sys.path(), &steps).expect("laid");
        let judged = part_of_the_machine(sys.path(), &device);
        let said = match &judged {
            Ok(()) => None,
            Err(Error::Unplaced { top: hung }) => {
                prop_assert_eq!(hung.as_str(), top);
                Some((0, "unplaced"))
            }
            Err(Error::Pluggable { device }) => Some((index_of(&names, device), "pluggable")),
            Err(Error::Removable { device }) => Some((index_of(&names, device), "removable")),
            Err(Error::Wireless { device }) => Some((index_of(&names, device), "wireless")),
            Err(error) => return Err(TestCaseError::fail(atomos_error::said(error))),
        };
        prop_assert_eq!(said, modelled(top, &kinds));
    }
}

/// Where `name` stands among `names`.
fn index_of(names: &[String], name: &str) -> usize {
    names
        .iter()
        .position(|each| each == name)
        .unwrap_or(usize::MAX)
}
