// SPDX-License-Identifier: Apache-2.0

//! The machine's power supplies, read from sysfs and taken together: only
//! the machine's own count -- placed in the machine by its firmware first,
//! and then not scoped to a device --, several batteries are summed by
//! their energy, and the order a directory lists them in changes nothing
//! (§5d rule 41).

mod common;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use atomos_device_place::laying::{self, ACPI_BATTERY};
use atomos_power::gauge::Reading;
use atomos_power::supply::{
    Amount, Battery, Behaviour, ChargeType, Control, Error, Kind, Listed, Place, Scope, Source,
    Status, Supply, Unread, behaviour, charge_type, listed, read, threshold,
};
use atomos_testkit::run::Run;
use proptest::prelude::*;

/// The owner's low battery, the oracle of `Supply::low` (Q-631, P-5): 20 %
/// or less, which the runtime catalogue's battery row holds.
const LOW: u8 = 20;

#[test]
fn a_laptop_on_its_adapter_is_on_mains_and_its_mouse_s_battery_does_not_count() {
    let root = common::directory();
    common::intel_laptop(root.path());
    let Listed {
        sources,
        excluded,
        unread,
    } = listed(root.path());
    assert!(unread.is_empty(), "{unread:?}");
    // The mouse's battery is left out by its scope, as ever, and not said.
    assert!(excluded.is_empty(), "{:?}", said_each(&excluded));
    assert_eq!(sources.len(), 3);
    let supply = Supply::of(&sources);
    assert_eq!(
        supply,
        Supply {
            mains: true,
            outside: true,
            battery: Some(Battery {
                percent: Some(64),
                charging: true
            })
        }
    );
    assert!(!supply.on_battery() && !supply.low());
    assert_eq!(
        supply.to_string(),
        "on mains, the battery at 64 %, charging"
    );

    common::mains(root.path(), false);
    common::battery(root.path(), "BAT0", "Discharging", 10_000_000);
    let supply = Supply::of(&listed(root.path()).sources);
    assert!(supply.on_battery() && supply.low());
    assert_eq!(supply.to_string(), "on battery, the battery at 20 %");

    // A charger the kernel lists as off line -- a USB-C one behind a
    // port it does not see -- while the battery charges: power comes from
    // outside (review of decision 0202; decision 0448, point 1).
    common::battery(root.path(), "BAT0", "Charging", 10_000_000);
    let supply = Supply::of(&listed(root.path()).sources);
    assert!(supply.mains && !supply.on_battery() && !supply.low());
}

#[test]
fn what_cannot_be_read_is_passed_over_and_said() {
    let root = common::directory();
    common::write(
        root.path(),
        "class/power_supply/ACAD/uevent",
        "POWER_SUPPLY_ONLINE=1\n",
    );
    std::fs::create_dir_all(root.path().join("class/power_supply/hollow"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Listed {
        sources,
        mut unread,
        ..
    } = listed(root.path());
    assert_eq!(sources, []);
    unread.sort_by_key(ToString::to_string);
    let said: Vec<String> = unread
        .iter()
        .map(|unread| atomos_error::said(unread))
        .collect();
    assert_eq!(
        said,
        [
            "the power supply ACAD could not be understood: it says no POWER_SUPPLY_TYPE",
            "the power supply hollow could not be read: No such file or directory (os error 2)",
        ]
    );
    assert!(matches!(unread[0], Unread::Malformed(..)));
    assert_eq!(listed(&root.path().join("absent")).sources, []);

    // A battery whose place does not read is read, said, and counts for
    // nothing: its place is no proof that it is the machine's (REQ-POWER-8).
    let root = common::directory();
    common::write(
        root.path(),
        "class/power_supply/looped/uevent",
        "POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_CAPACITY=1\n",
    );
    std::fs::create_dir_all(root.path().join("devices"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let device = root.path().join("class/power_supply/looped/device");
    std::os::unix::fs::symlink("device", &device)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Listed {
        sources,
        excluded,
        unread,
    } = listed(root.path());
    assert!(excluded.is_empty(), "{:?}", said_each(&excluded));
    assert_eq!(
        said_each(&unread),
        [format!(
            "the power supply looped is left out of the machine's: its place {} could not be \
             read: Too many levels of symbolic links (os error 40)",
            device.display()
        )]
    );
    assert!(matches!(unread[0], Unread::Place(..)));
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].place, Place::Apart);
    let supply = Supply::of(&sources);
    assert!(!supply.on_battery() && !supply.low(), "{supply:?}");
}

/// `source`, its device found placed in the machine, as [`listed`] finds a
/// battery of the machine's own.
fn own(source: Source) -> Source {
    Source {
        place: Place::Machine,
        ..source
    }
}

/// Each of `errors` said whole, with every cause under it.
fn said_each<E: std::error::Error>(errors: &[E]) -> Vec<String> {
    errors
        .iter()
        .map(|error| atomos_error::said(error))
        .collect()
}

#[test]
fn a_battery_that_says_no_amount_is_read_by_its_capacity_or_not_at_all() {
    let unknown =
        own(read(b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS=Unknown\n").expect("read"));
    let supply = Supply::of(&[unknown]);
    assert_eq!(
        supply.battery,
        Some(Battery {
            percent: None,
            charging: false
        })
    );
    // A battery whose status is unknown is read by what it says: it does
    // not discharge, whatever is listed beside it (decision 0448).
    assert!(supply.mains && !supply.outside);
    assert_eq!(supply.to_string(), "on mains, the battery's charge unknown");
    let gone = own(read(
        b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_PRESENT=0\nPOWER_SUPPLY_CAPACITY=3\n",
    )
    .expect("read"));
    assert_eq!(Supply::of(&[gone]), Supply::MAINS);
    assert_eq!(Supply::MAINS.to_string(), "on mains, without a battery");
}

/// A supply of the machine's ([`own`]) read from a `uevent` file of these
/// `lines`, each said where it is some.
fn uevent<const N: usize>(lines: [Option<String>; N]) -> Source {
    let file: String = lines
        .into_iter()
        .flatten()
        .map(|line| line + "\n")
        .collect();
    own(read(file.as_bytes()).expect("read"))
}

/// A supply from outside the machine as the kernel lists it: `kind`, the
/// word of its `POWER_SUPPLY_TYPE`, `scope` its `POWER_SUPPLY_SCOPE` where
/// it says one, and `online` its `POWER_SUPPLY_ONLINE` where it says one.
fn listed_outside(kind: &str, scope: Option<&str>, online: Option<bool>) -> Source {
    let lines = [
        Some(format!("POWER_SUPPLY_TYPE={kind}")),
        scope.map(|scope| format!("POWER_SUPPLY_SCOPE={scope}")),
        online.map(|online| format!("POWER_SUPPLY_ONLINE={}", u8::from(online))),
    ];
    uevent(lines)
}

/// A battery of the machine's that says `status` -- none where `None` --
/// and holds `energy` µWh of 50 Wh, its end threshold `end` where it has
/// one, its charge type `charge_type` where it says one.
fn battery_of(
    status: Option<&str>,
    energy: u64,
    end: Option<u8>,
    charge_type: Option<ChargeType>,
) -> Source {
    let lines = [
        Some(String::from("POWER_SUPPLY_TYPE=Battery")),
        Some(String::from("POWER_SUPPLY_PRESENT=1")),
        Some(String::from("POWER_SUPPLY_ENERGY_FULL=50000000")),
        Some(format!("POWER_SUPPLY_ENERGY_NOW={energy}")),
        status.map(|status| format!("POWER_SUPPLY_STATUS={status}")),
    ];
    let mut battery = uevent(lines);
    battery.control = Control {
        end,
        charge_type,
        ..Control::NONE
    };
    battery
}

/// µWh of 50 Wh that are `percent` of it.
const fn at_percent(percent: u64) -> u64 {
    percent * 500_000
}

/// Verifies: REQ-POWER-23, REQ-POWER-24 (decision 0448: on battery
/// whenever a system battery discharges, whatever supply from outside is
/// online, and whether one is online said beside it).
/// Technique: decision table -- every status a battery says against no
/// supply from outside, one off line, one that says nothing and one
/// online, of every kind the kernel names. Oracle: the decision, each
/// row's answer written out.
#[test]
fn a_battery_that_discharges_puts_the_machine_on_battery_whatever_is_online() {
    // Each status: on mains without a supply from outside online, and
    // with one. A firmware's `Unknown` -- or no status at all -- is read as
    // it says, no discharge: one reading cannot tell a falling charge from
    // a steady one, and such a battery behind a charger the kernel does not
    // list would otherwise power the machine off at every start.
    let statuses = [
        (Some("Charging"), true, true),
        (Some("Discharging"), false, false),
        (Some("Not charging"), true, true),
        (Some("Full"), true, true),
        (Some("Unknown"), true, true),
        (None, true, true),
    ];
    // Each supply listed beside the battery, and whether it is a supply
    // from outside that is online.
    let beside = [
        (None, false),
        (Some(listed_outside("Mains", None, Some(false))), false),
        (Some(listed_outside("Mains", None, None)), false),
        (Some(listed_outside("Mains", None, Some(true))), true),
        (Some(listed_outside("USB", None, Some(true))), true),
        (Some(listed_outside("USB_PD", None, Some(true))), true),
        (Some(listed_outside("USB_C", None, Some(true))), true),
        (Some(listed_outside("Wireless", None, Some(true))), true),
        (Some(listed_outside("BrickID", None, Some(true))), true),
        (
            Some(listed_outside("Mains", Some("System"), Some(true))),
            true,
        ),
        // A UPS the kernel drives, and a dock's own supply scoped to it,
        // power no part of the machine the kernel sees as its own.
        (Some(listed_outside("UPS", None, Some(true))), false),
        (
            Some(listed_outside("USB", Some("Device"), Some(true))),
            false,
        ),
    ];
    for (status, without, with) in statuses {
        for (other, online) in &beside {
            let mut sources = vec![battery_of(status, at_percent(57), None, None)];
            sources.extend(other.iter().copied());
            let taken = Supply::of(&sources);
            let wanted = if *online { with } else { without };
            assert_eq!(
                (taken.mains, taken.outside),
                (wanted, *online),
                "{status:?} beside {other:?}"
            );
            assert_eq!(taken.on_battery(), !wanted, "{status:?} beside {other:?}");
        }
    }
}

/// Verifies: REQ-POWER-23 -- a firmware's own discharge down to its
/// charge limit is no discharge of the machine's. Technique: decision
/// table and boundary values about the end threshold. Oracle: decision
/// 0448 -- power comes from outside again at the limit, by design, where
/// a supply from outside is online and the limit is in force.
#[test]
fn a_firmware_s_discharge_down_to_its_limit_leaves_the_machine_on_mains() {
    let online = listed_outside("Mains", None, Some(true));
    let custom = Some(ChargeType::Custom);
    let cases = [
        // Above its limit, a supply from outside online: the firmware's.
        (
            "above 80, no type said",
            at_percent(90),
            Some(80),
            None,
            true,
            true,
        ),
        (
            "above 80, Custom",
            at_percent(90),
            Some(80),
            custom,
            true,
            true,
        ),
        // 80.2 %, read as 80 % but above it: the amount decides, exactly.
        (
            "80.2 % of an 80 limit",
            40_100_000,
            Some(80),
            custom,
            true,
            true,
        ),
        // At or below its limit the charger is too weak: on battery.
        ("at 80 of 80", at_percent(80), Some(80), custom, true, false),
        ("below 80", at_percent(50), Some(80), custom, true, false),
        // Without a supply from outside nothing powers it but the battery.
        (
            "above 80, nothing online",
            at_percent(90),
            Some(80),
            custom,
            false,
            false,
        ),
        // A limit not in force, or none below a hundred, is no limit.
        (
            "above a Standard 80",
            at_percent(90),
            Some(80),
            Some(ChargeType::Standard),
            true,
            false,
        ),
        (
            "above a limit of 100",
            at_percent(90),
            Some(100),
            custom,
            true,
            false,
        ),
        ("no limit", at_percent(90), None, None, true, false),
    ];
    for (what, energy, end, charge_type, outside, mains) in cases {
        let mut sources = vec![battery_of(Some("Discharging"), energy, end, charge_type)];
        if outside {
            sources.push(online);
        }
        let taken = Supply::of(&sources);
        assert_eq!((taken.mains, taken.outside), (mains, outside), "{what}");
    }
    // A battery that says its capacity alone is judged by it; one that
    // says no charge at all is never above its limit.
    let said = |lines: &str| {
        let mut battery = own(read(
            format!("POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS=Discharging\n{lines}")
                .as_bytes(),
        )
        .expect("read"));
        battery.control.end = Some(80);
        Supply::of(&[battery, online]).mains
    };
    assert!(said("POWER_SUPPLY_CAPACITY=81\n"));
    assert!(!said("POWER_SUPPLY_CAPACITY=80\n"));
    assert!(!said(""));
    // One that counts charge, in µAh, is judged by its charge.
    assert!(said(
        "POWER_SUPPLY_CHARGE_NOW=3300000\nPOWER_SUPPLY_CHARGE_FULL=4000000\n"
    ));
    assert!(!said(
        "POWER_SUPPLY_CHARGE_NOW=3200000\nPOWER_SUPPLY_CHARGE_FULL=4000000\n"
    ));
    // A discharge the person forced beside the charger (`force-discharge`),
    // no limit below it, is the battery's: it powers the machine, and that
    // the firmware hands back to the charger before it is empty is no
    // firmware's promise, so the power-off at 2 % stays (decision 0448).
    let mut forced = battery_of(Some("Discharging"), at_percent(90), None, None);
    forced.control.behaviour = Some(Behaviour::ForceDischarge);
    assert!(Supply::of(&[forced, online]).on_battery());
}

/// Verifies: REQ-POWER-23 with two batteries. Technique: decision table.
/// Oracle: decision 0448 -- any one of the machine's batteries that drains
/// puts it on battery; a device's never does.
#[test]
fn of_two_batteries_one_that_drains_puts_the_machine_on_battery() {
    let online = listed_outside("Mains", None, Some(true));
    let custom = Some(ChargeType::Custom);
    let second =
        |status: &str, energy: u64, end: Option<u8>| battery_of(Some(status), energy, end, custom);
    // A device's battery, placed in the machine by its firmware -- a
    // built-in stylus's --: its scope alone leaves it out.
    let mouse = own(read(
        b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_SCOPE=Device\n\
              POWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_CAPACITY=5\n",
    )
    .expect("read"));
    let cases = [
        (
            "one drains, the other held",
            [
                second("Discharging", at_percent(50), None),
                second("Not charging", at_percent(90), None),
            ],
            false,
            false,
        ),
        (
            "one charges, the other drains",
            [
                second("Charging", at_percent(50), None),
                second("Discharging", at_percent(50), None),
            ],
            false,
            true,
        ),
        (
            "one discharged by its firmware to its limit, the other drains",
            [
                second("Discharging", at_percent(90), Some(80)),
                second("Discharging", at_percent(90), None),
            ],
            false,
            false,
        ),
        (
            "one discharged by its firmware to its limit, the other full",
            [
                second("Discharging", at_percent(90), Some(80)),
                second("Full", at_percent(100), None),
            ],
            true,
            false,
        ),
        (
            "both at rest",
            [
                second("Not charging", at_percent(80), Some(80)),
                second("Full", at_percent(100), None),
            ],
            true,
            false,
        ),
    ];
    for (what, batteries, mains, charging) in cases {
        let mut sources = batteries.to_vec();
        sources.extend([online, mouse]);
        let taken = Supply::of(&sources);
        assert_eq!(taken.mains, mains, "{what}");
        assert!(taken.outside, "{what}");
        assert_eq!(
            taken.battery.map(|battery| battery.charging),
            Some(charging),
            "{what}"
        );
    }
}

/// The script that makes a fixture of a machine's sysfs, beside the
/// fixtures it made.
fn fixture_script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/machines/make-fixtures.sh")
}

/// Every file below `root` whose path passes through a class's
/// `power_supply`: a tree's supplies, by their places, sorted. Links are
/// not followed.
fn supply_files(root: &Path) -> Vec<PathBuf> {
    fn walk(root: &Path, below: &Path, found: &mut Vec<PathBuf>) {
        let entries = std::fs::read_dir(root.join(below))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for entry in entries {
            let entry = entry.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let kind = entry
                .file_type()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let path = below.join(entry.file_name());
            if kind.is_dir() {
                walk(root, &path, found);
            } else if kind.is_file()
                && path
                    .components()
                    .any(|part| part.as_os_str() == "power_supply")
            {
                found.push(path);
            }
        }
    }
    let mut found = Vec::new();
    walk(root, Path::new(""), &mut found);
    found.sort();
    found
}

/// QA's listing of the test laptop's class of supplies, as taken on
/// 2026-12-30 at 06:43 (`20261230T0643-power_supply.txt`), each entry's
/// line as it was and, of its files, the type alone.
const LISTING: &str = "=== /sys/class/power_supply/AC -> /sys/devices/platform/ACPI0003:00/power_supply/AC\n\
                       online=1 \ntype=Mains \n\
                       === /sys/class/power_supply/BAT0 -> \
                       /sys/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0C0A:00/power_supply/BAT0\n\
                       present=1 \ntype=Battery \n";

/// Verifies: the fixture script makes the test laptop's supplies where the
/// committed fixture holds them, from the capture's archive, which keeps
/// no links, and from a tree whose class entries link to their devices
/// (the independent review of block ownsupplies, finding 1). Technique:
/// scenario -- the archive's class with QA's listing of it and without, and
/// a tree laid as the kernel lays it. Oracle: the fixture's supply files,
/// at the same places; an entry that is no link and that no listing names
/// refused, said by its name.
#[test]
fn the_fixture_script_places_the_supplies_by_their_links_or_the_capture_s_listing() {
    let root = common::directory();
    let archive = root.path().join("archive");
    common::write(
        &archive,
        "class/power_supply/AC/uevent",
        "POWER_SUPPLY_TYPE=Mains\n",
    );
    common::write(
        &archive,
        "class/power_supply/BAT0/uevent",
        "POWER_SUPPLY_TYPE=Battery\n",
    );
    let listing = root.path().join("power_supply.txt");
    common::write(root.path(), "power_supply.txt", LISTING);
    let linked = root.path().join("linked");
    common::mains(&linked, true);
    common::battery(&linked, "BAT0", "Charging", 40_000_000);
    let made = |name: &str, sysfs: &Path, listing: &Path| {
        Run::new("sh")
            .args([
                fixture_script().as_os_str(),
                OsStr::new(name),
                sysfs.as_os_str(),
                listing.as_os_str(),
                root.path().as_os_str(),
            ])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/machines/hp-elitebook-650-g10");
    let committed = supply_files(&fixture);
    assert_eq!(committed.len(), 2, "{committed:?}");
    for (name, sysfs, listing) in [
        ("from-archive", &archive, listing.as_path()),
        ("from-links", &linked, Path::new("")),
    ] {
        let out = made(name, sysfs, listing);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let tree = root.path().join(name);
        assert_eq!(supply_files(&tree), committed, "{name}");
        assert!(!tree.join("class").exists(), "{name}");
    }
    let out = made("refused", &archive, Path::new(""));
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "make-fixtures.sh: class/power_supply/AC is no link to its device, and no listing \
         names its place\n"
    );
}

/// Verifies: a fixture's supply at a place the tests do not lay stops the
/// test rather than being left out of it unseen (the independent review
/// of block ownsupplies, finding 2). Technique: error guessing -- a UCSI
/// supply below the platform bus, as a capture of a laptop with USB-C
/// may hold. Oracle: the test stops, naming the supply and its place.
#[test]
#[should_panic(
    expected = "the power supply ucsi-source-psy-USBC000:001 is below devices/platform/USBC000:00, \
                a place the tests do not lay"
)]
fn a_fixture_s_supply_at_a_place_the_tests_do_not_lay_stops_the_test() {
    let root = common::directory();
    common::write(
        root.path(),
        "devices/platform/USBC000:00/power_supply/ucsi-source-psy-USBC000:001/uevent",
        "POWER_SUPPLY_TYPE=USB\n",
    );
    common::linked(root.path());
}

/// Verifies: REQ-POWER-23 on the test laptop's own supplies, as its
/// capture read them (the `hp-elitebook-650-g10` fixture on its adapter, its battery
/// `Not charging` at 99 %), and on the same lines with the battery
/// `Discharging`, as a charger too weak for the load leaves them.
/// Technique: example from a real machine, with its breaker. Oracle:
/// decision 0448 and what is said in the journal of either.
#[test]
fn the_test_laptop_on_its_adapter_is_on_mains_and_on_battery_where_it_drains() {
    let root = common::directory();
    common::copied("hp-elitebook-650-g10", root.path());
    let place = "class/power_supply/BAT0/uevent";
    let Listed {
        sources,
        excluded,
        unread,
    } = listed(root.path());
    assert!(
        unread.is_empty() && excluded.is_empty(),
        "{unread:?} {:?}",
        said_each(&excluded)
    );
    assert!(sources.iter().all(|source| source.place == Place::Machine));
    let supply = Supply::of(&sources);
    assert!(supply.mains && supply.outside, "{supply:?}");
    assert_eq!(supply.to_string(), "on mains, the battery at 99 %");
    let captured = common::read(root.path(), place);
    let draining = captured.replace("STATUS=Not charging", "STATUS=Discharging");
    assert_ne!(draining, captured);
    common::write(root.path(), place, &draining);
    let supply = Supply::of(&listed(root.path()).sources);
    assert!(supply.on_battery() && supply.outside, "{supply:?}");
    assert_eq!(
        supply.to_string(),
        "on battery though a supply from outside is online, the battery at 99 %"
    );
}

/// Verifies: REQ-POWER-26 (only supplies the firmware places count; the
/// finding attack-r70-1), with decision 0202's scope as the second reason.
/// Technique: partition over the places a supply is listed at, read by
/// `listed` from a sysfs tree laid as the kernel lays it -- the test
/// laptop's own adapter and battery (its fixture), a 1-Wire gauge's
/// battery, a charger on a USB port a person plugs into, a built-in
/// stylus's battery scoped to it and a battery of no device. Oracle:
/// decision 0202 as amended 2027-01-01: place first, scope second, and a
/// supply left out by its place alone said with why.
#[test]
fn a_supply_counts_by_its_place_first_and_its_scope_second() {
    let root = common::directory();
    let sys = root.path();
    common::copied("hp-elitebook-650-g10", sys);
    common::one_wire_battery(sys);
    laying::member(sys, "power_supply", "usb-charger", laying::PLUGGED_USB).expect("laid");
    common::write(
        sys,
        "class/power_supply/usb-charger/uevent",
        "POWER_SUPPLY_NAME=usb-charger\nPOWER_SUPPLY_TYPE=USB\nPOWER_SUPPLY_ONLINE=1\n",
    );
    laying::member(
        sys,
        "power_supply",
        "wacom_battery_0",
        laying::I2C_DIGITISER,
    )
    .expect("laid");
    common::write(
        sys,
        "class/power_supply/wacom_battery_0/uevent",
        "POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_SCOPE=Device\nPOWER_SUPPLY_STATUS=Discharging\n\
         POWER_SUPPLY_CAPACITY=1\n",
    );
    laying::unparented(sys, "power_supply", "test_battery").expect("laid");
    common::write(
        sys,
        "class/power_supply/test_battery/uevent",
        "POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_CAPACITY=1\n",
    );
    let Listed {
        sources,
        mut excluded,
        unread,
    } = listed(sys);
    assert!(unread.is_empty(), "{unread:?}");
    assert_eq!(sources.len(), 6);
    excluded.sort_by(|left, right| left.name.cmp(&right.name));
    let said: Vec<String> = excluded
        .iter()
        .map(|excluded| atomos_error::said(excluded))
        .collect();
    assert_eq!(
        said,
        [
            "the power supply ds2760-battery.0 is not the machine's and does not count: it hangs \
             from w1_bus_master1, which no firmware places in the machine",
            "the power supply test_battery is not the machine's and does not count: it is linked \
             to no device",
            "the power supply usb-charger is not the machine's and does not count: it is below the \
             USB device 1-2, which is not fixed in the machine",
        ]
    );
    let supply = Supply::of(&sources);
    assert!(supply.mains && supply.outside, "{supply:?}");
    assert_eq!(supply.to_string(), "on mains, the battery at 99 %");

    // Beside a battery of the machine's that drains, a charger plugged in
    // is no supply from outside of the machine's.
    let root = common::directory();
    let sys = root.path();
    laying::member(sys, "power_supply", "usb-charger", laying::PLUGGED_USB).expect("laid");
    common::write(
        sys,
        "class/power_supply/usb-charger/uevent",
        "POWER_SUPPLY_TYPE=USB\nPOWER_SUPPLY_ONLINE=1\n",
    );
    laying::member(sys, "power_supply", "BAT0", ACPI_BATTERY).expect("laid");
    common::battery(sys, "BAT0", "Discharging", 20_000_000);
    let supply = Supply::of(&listed(sys).sources);
    assert!(supply.on_battery() && !supply.outside, "{supply:?}");
    assert_eq!(supply.to_string(), "on battery, the battery at 40 %");
}

#[test]
fn every_kind_and_status_the_kernel_names_is_told_apart() {
    for (word, kind) in [
        ("Mains", Kind::Mains),
        ("USB_PD", Kind::Mains),
        ("Wireless", Kind::Mains),
        ("BrickID", Kind::Mains),
        ("UPS", Kind::Other),
        ("Unknown", Kind::Other),
    ] {
        let source = read(format!("POWER_SUPPLY_TYPE={word}\n").as_bytes()).expect("read");
        assert_eq!(source.kind, kind, "{word}");
    }
    for (word, status) in [
        ("Charging", Status::Charging),
        ("Discharging", Status::Discharging),
        ("Not charging", Status::NotCharging),
        ("Full", Status::Full),
        ("Unknown", Status::Unknown),
    ] {
        let source = read(
            format!(
                "POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS={word}\nPOWER_SUPPLY_SCOPE=System\n"
            )
            .as_bytes(),
        )
        .expect("read");
        assert_eq!(source.status, Some(status), "{word}");
        assert_eq!(source.scope, Scope::System);
    }
    let charge = own(read(
        b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_CHARGE_NOW=1000\nPOWER_SUPPLY_CHARGE_FULL=4000\n\
              POWER_SUPPLY_CAPACITY=250\n",
    )
    .expect("read"));
    assert_eq!(
        charge.charge,
        Some(Amount {
            now: 1000,
            full: 4000
        })
    );
    assert_eq!(charge.capacity, Some(100));
    assert_eq!(
        Supply::of(&[charge])
            .battery
            .and_then(|battery| battery.percent),
        Some(25)
    );
    let empty =
        read(b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_ENERGY_FULL=0\nPOWER_SUPPLY_ENERGY_NOW=0\n")
            .expect("read");
    assert_eq!(empty.energy, None);
}

#[test]
fn mixed_batteries_are_averaged_by_what_each_says() {
    let with_energy = own(read(
        b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_ENERGY_NOW=40\nPOWER_SUPPLY_ENERGY_FULL=100\n",
    )
    .expect("read"));
    let with_capacity =
        own(read(b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_CAPACITY=80\n").expect("read"));
    let silent = own(read(b"POWER_SUPPLY_TYPE=Battery\n").expect("read"));
    let supply = Supply::of(&[with_energy, with_capacity, silent]);
    assert_eq!(supply.battery.and_then(|battery| battery.percent), Some(60));
}

/// Verifies: the fuel gauge's readings (R21.4). Technique: example per
/// key. Oracle: the kernel's ABI -- a power and a current in µW and µA,
/// negative where some drivers say a discharge, a voltage in µV.
#[test]
fn a_battery_s_rate_and_voltage_are_read_as_their_magnitudes() {
    let source = read(
        b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_POWER_NOW=-8500000\n\
          POWER_SUPPLY_CURRENT_NOW=650000\nPOWER_SUPPLY_VOLTAGE_NOW=12954000\n",
    )
    .expect("read");
    assert_eq!(
        (source.power, source.current, source.voltage),
        (Some(8_500_000), Some(650_000), Some(12_954_000))
    );
    assert_eq!(source.control, Control::NONE);
    assert_eq!(
        read(b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_POWER_NOW=-\n"),
        Err(Error::Number {
            key: "POWER_NOW".to_owned(),
            value: "-".to_owned()
        })
    );
    // A voltage said negative costs the battery nothing.
    assert_eq!(
        read(b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_VOLTAGE_NOW=-1\n")
            .map(|source| source.voltage),
        Ok(Some(1))
    );
}

/// Verifies: the charge control's files read (clarity round 14, X14-2).
/// Technique: partition of each file's forms. Oracle: the kernel's ABI
/// (`charge_control_*_threshold` a percentage; `charge_behaviour` and
/// `charge_types` the values offered, the one in force in brackets, or
/// the one alone, `charge_type`; their words those of
/// `power_supply_charge_behaviour_text` and `power_supply_charge_type_text`).
#[test]
fn a_battery_s_charge_control_files_are_read_in_every_form_the_kernel_writes() {
    assert_eq!(threshold(b"80\n"), Ok(80));
    assert_eq!(threshold(b"0"), Ok(0));
    assert_eq!(threshold(b"250\n"), Ok(100));
    assert_eq!(
        threshold(b"eighty\n"),
        Err(Error::Number {
            key: "charge_control_threshold".to_owned(),
            value: "eighty".to_owned()
        })
    );
    assert_eq!(
        threshold(b"\xff"),
        Err(Error::NotText("charge_control_threshold".to_owned()))
    );
    assert_eq!(threshold(&[b'1'; 8193]), Err(Error::TooLong(8193)));
    for (text, chosen) in [
        ("auto\n", Behaviour::Auto),
        ("[auto] inhibit-charge force-discharge\n", Behaviour::Auto),
        (
            "auto [inhibit-charge] force-discharge\n",
            Behaviour::InhibitCharge,
        ),
        (
            "auto inhibit-charge [inhibit-charge-awake]\n",
            Behaviour::InhibitChargeAwake,
        ),
        ("[force-discharge]\n", Behaviour::ForceDischarge),
    ] {
        assert_eq!(behaviour(text.as_bytes()), Ok(chosen), "{text}");
    }
    for (text, refused) in [
        ("auto inhibit-charge\n", "auto inhibit-charge"),
        ("", ""),
        ("[trickle]\n", "trickle"),
    ] {
        assert_eq!(
            behaviour(text.as_bytes()),
            Err(Error::Word {
                file: "charge_behaviour",
                word: refused.to_owned()
            }),
            "{text}"
        );
    }
    for (text, chosen) in [
        ("Unknown\n", ChargeType::Unknown),
        ("N/A\n", ChargeType::NotApplicable),
        ("Trickle\n", ChargeType::Trickle),
        ("Fast\n", ChargeType::Fast),
        ("Standard\n", ChargeType::Standard),
        ("Adaptive\n", ChargeType::Adaptive),
        ("Custom\n", ChargeType::Custom),
        ("Long Life\n", ChargeType::LongLife),
        ("Bypass\n", ChargeType::Bypass),
        ("Fast [Standard] Adaptive Custom\n", ChargeType::Standard),
        ("Standard [Long Life] Custom\n", ChargeType::LongLife),
    ] {
        assert_eq!(charge_type(text.as_bytes()), Ok(chosen), "{text}");
    }
    assert_eq!(
        charge_type(b"Overcharge\n").map_err(|error| error.to_string()),
        Err("\"Overcharge\" is no value of charge_type the kernel names".to_owned())
    );
}

/// Verifies: a battery's charge control read by `listed` from the files
/// beside its `uevent`, and a supply from outside's never looked for.
/// Technique: example. Oracle: the kernel's ABI, the files' names.
#[test]
fn listed_reads_a_battery_s_charge_control_beside_its_uevent() {
    let root = common::directory();
    common::battery(root.path(), "BAT0", "Not charging", 40_000_000);
    common::write(
        root.path(),
        "class/power_supply/BAT0/charge_control_start_threshold",
        "75\n",
    );
    common::write(
        root.path(),
        "class/power_supply/BAT0/charge_control_end_threshold",
        "80\n",
    );
    common::write(
        root.path(),
        "class/power_supply/BAT0/charge_behaviour",
        "[auto] inhibit-charge\n",
    );
    // A supply from outside offers none, and none is looked for.
    common::mains(root.path(), true);
    common::write(
        root.path(),
        "class/power_supply/AC/charge_behaviour",
        "[nothing]\n",
    );
    let Listed {
        sources, unread, ..
    } = listed(root.path());
    assert!(unread.is_empty(), "{unread:?}");
    let battery = sources
        .iter()
        .find(|source| source.kind == Kind::Battery)
        .expect("the battery");
    assert_eq!(
        battery.control,
        Control {
            start: Some(75),
            end: Some(80),
            behaviour: Some(Behaviour::Auto),
            charge_type: None,
        }
    );
}

/// Verifies: a file of the charge control that cannot be read is said and
/// passes over that part alone. Technique: error guessing -- a file that
/// is a directory, one that does not read. Oracle: the battery's charge
/// still read from its `uevent`.
#[test]
fn a_charge_control_that_cannot_be_read_is_said_and_the_battery_still_read() {
    let root = common::directory();
    common::battery(root.path(), "BAT0", "Discharging", 25_000_000);
    std::fs::create_dir_all(
        root.path()
            .join("class/power_supply/BAT0/charge_control_end_threshold"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    common::write(
        root.path(),
        "class/power_supply/BAT0/charge_behaviour",
        "sometimes\n",
    );
    let Listed {
        sources,
        mut unread,
        ..
    } = listed(root.path());
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].control, Control::NONE);
    assert_eq!(
        Supply::of(&sources)
            .battery
            .and_then(|battery| battery.percent),
        Some(50)
    );
    unread.sort_by_key(ToString::to_string);
    let said: Vec<String> = unread
        .iter()
        .map(|unread| atomos_error::said(unread))
        .collect();
    assert_eq!(
        said,
        [
            "the charge control charge_behaviour of the power supply BAT0 could not be \
             understood: \"sometimes\" is no value of charge_behaviour the kernel names",
            "the charge control charge_control_end_threshold of the power supply BAT0 could not \
             be read: Is a directory (os error 21)",
        ]
    );
    assert!(matches!(unread[0], Unread::ControlMalformed(..)));
    assert!(matches!(unread[1], Unread::ControlIo(..)));
}

/// A supply proptest makes: any kind, place, scope and state.
fn source() -> impl Strategy<Value = Source> {
    let amount = proptest::option::of(
        (0_u64..200_000_000, 1_u64..200_000_000).prop_map(|(now, full)| Amount { now, full }),
    );
    (
        prop_oneof![Just(Kind::Mains), Just(Kind::Battery), Just(Kind::Other)],
        (
            prop_oneof![Just(Place::Machine), Just(Place::Apart)],
            prop_oneof![Just(Scope::System), Just(Scope::Device)],
        ),
        proptest::option::of(any::<bool>()),
        proptest::option::of(any::<bool>()),
        proptest::option::of(prop_oneof![
            Just(Status::Charging),
            Just(Status::Discharging),
            Just(Status::NotCharging),
            Just(Status::Full),
            Just(Status::Unknown),
        ]),
        proptest::option::of(0_u8..=100),
        amount.clone(),
        amount,
    )
        .prop_map(
            |(kind, (place, scope), online, present, status, capacity, energy, charge)| Source {
                kind,
                place,
                scope,
                online,
                present,
                status,
                capacity,
                energy,
                charge,
                power: None,
                current: None,
                voltage: None,
                control: Control::NONE,
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_order_supplies_are_listed_in_changes_nothing(
        (sources, shuffled) in proptest::collection::vec(source(), 0..6)
            .prop_flat_map(|sources| (Just(sources.clone()), Just(sources).prop_shuffle())),
    ) {
        prop_assert_eq!(Supply::of(&sources), Supply::of(&shuffled));
    }

    #[test]
    fn a_supply_is_low_only_on_battery_at_twenty_percent_or_less(
        sources in proptest::collection::vec(source(), 0..6),
    ) {
        let supply = Supply::of(&sources);
        let percent = supply.battery.and_then(|battery| battery.percent);
        prop_assert!(percent.is_none_or(|percent| percent <= 100));
        prop_assert_eq!(
            supply.low(),
            supply.on_battery() && percent.is_some_and(|percent| percent <= LOW)
        );
        // A battery the firmware does not place in the machine, or a
        // device's, never makes the machine one with a battery, nor its
        // gauge read another (REQ-POWER-26).
        let own: Vec<Source> = sources
            .iter()
            .filter(|source| source.place == Place::Machine && source.scope == Scope::System)
            .copied()
            .collect();
        prop_assert_eq!(Supply::of(&own), supply);
        prop_assert_eq!(Reading::of(&own), Reading::of(&sources));
    }

    /// Verifies: REQ-POWER-23, REQ-POWER-24. Technique: property over every
    /// set of supplies. Oracle: decision 0448 -- a battery of the machine's
    /// that discharges below any limit puts it on battery whatever else is
    /// listed, and a supply from outside is online exactly where one of the
    /// machine's says so.
    #[test]
    fn a_draining_battery_puts_any_machine_on_battery(
        sources in proptest::collection::vec(source(), 0..6),
    ) {
        let mut with = sources.clone();
        with.push(battery_of(Some("Discharging"), at_percent(57), None, None));
        let taken = Supply::of(&with);
        prop_assert!(taken.on_battery());
        let online = sources.iter().any(|source| {
            source.kind == Kind::Mains
                && source.place == Place::Machine
                && source.scope == Scope::System
                && source.online == Some(true)
        });
        prop_assert_eq!(taken.outside, online);
        prop_assert_eq!(Supply::of(&sources).outside, online);
    }

    #[test]
    fn a_supply_file_reads_back_what_it_says(
        online in any::<bool>(),
        capacity in 0_u8..=100,
        now in 0_u64..1_000_000_000,
        full in 1_u64..1_000_000_000,
    ) {
        let file = format!(
            "POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_ONLINE={}\nPOWER_SUPPLY_CAPACITY={capacity}\n\
             POWER_SUPPLY_ENERGY_NOW={now}\nPOWER_SUPPLY_ENERGY_FULL={full}\n",
            u8::from(online)
        );
        let source = read(file.as_bytes()).map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
        prop_assert_eq!(source.online, Some(online));
        prop_assert_eq!(source.capacity, Some(capacity));
        prop_assert_eq!(source.energy, Some(Amount { now, full }));
    }
}
