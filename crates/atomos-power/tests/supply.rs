// SPDX-License-Identifier: Apache-2.0

//! The machine's power supplies, read from sysfs and taken together: only
//! the machine's own count, several batteries are summed by their energy,
//! and the order a directory lists them in changes nothing (§5d rule 41).

mod common;

use atomos_power::supply::{
    Amount, Battery, Behaviour, ChargeType, Control, Error, Kind, Scope, Source, Status, Supply,
    Unread, behaviour, charge_type, listed, read, threshold,
};
use proptest::prelude::*;

/// The owner's low battery, the oracle of `Supply::low` (Q-631, P-5): 20 %
/// or less, which the runtime catalogue's battery row holds.
const LOW: u8 = 20;

#[test]
fn a_laptop_on_its_adapter_is_on_mains_and_its_mouse_s_battery_does_not_count() {
    let root = common::directory();
    common::intel_laptop(root.path());
    let (sources, unread) = listed(root.path());
    assert!(unread.is_empty(), "{unread:?}");
    assert_eq!(sources.len(), 3);
    let supply = Supply::of(&sources);
    assert_eq!(
        supply,
        Supply {
            mains: true,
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
    let supply = Supply::of(&listed(root.path()).0);
    assert!(supply.on_battery() && supply.low());
    assert_eq!(supply.to_string(), "on battery, the battery at 20 %");

    // A charger the kernel lists as off line -- a USB-C one behind a
    // port it does not see -- while the battery charges: power comes from
    // outside, as UPower decides (review of decision 0202).
    common::battery(root.path(), "BAT0", "Charging", 10_000_000);
    let supply = Supply::of(&listed(root.path()).0);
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
    let (sources, mut unread) = listed(root.path());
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
    assert_eq!(listed(&root.path().join("absent")).0, []);
}

#[test]
fn a_battery_that_says_no_amount_is_read_by_its_capacity_or_not_at_all() {
    let unknown = read(b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS=Unknown\n").expect("read");
    let supply = Supply::of(&[unknown]);
    assert_eq!(
        supply.battery,
        Some(Battery {
            percent: None,
            charging: false
        })
    );
    // Without a supply from outside, a battery not discharging is on mains.
    assert!(supply.mains);
    assert_eq!(supply.to_string(), "on mains, the battery's charge unknown");
    let gone =
        read(b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_PRESENT=0\nPOWER_SUPPLY_CAPACITY=3\n")
            .expect("read");
    assert_eq!(Supply::of(&[gone]), Supply::MAINS);
    assert_eq!(Supply::MAINS.to_string(), "on mains, without a battery");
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
    let charge = read(
        b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_CHARGE_NOW=1000\nPOWER_SUPPLY_CHARGE_FULL=4000\n\
          POWER_SUPPLY_CAPACITY=250\n",
    )
    .expect("read");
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
    let with_energy = read(
        b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_ENERGY_NOW=40\nPOWER_SUPPLY_ENERGY_FULL=100\n",
    )
    .expect("read");
    let with_capacity =
        read(b"POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_CAPACITY=80\n").expect("read");
    let silent = read(b"POWER_SUPPLY_TYPE=Battery\n").expect("read");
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
    common::write(
        root.path(),
        "class/power_supply/AC/charge_behaviour",
        "[nothing]\n",
    );
    common::mains(root.path(), true);
    let (sources, unread) = listed(root.path());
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
    let (sources, mut unread) = listed(root.path());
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

/// A supply proptest makes: any kind, scope and state.
fn source() -> impl Strategy<Value = Source> {
    let amount = proptest::option::of(
        (0_u64..200_000_000, 1_u64..200_000_000).prop_map(|(now, full)| Amount { now, full }),
    );
    (
        prop_oneof![Just(Kind::Mains), Just(Kind::Battery), Just(Kind::Other)],
        prop_oneof![Just(Scope::System), Just(Scope::Device)],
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
            |(kind, scope, online, present, status, capacity, energy, charge)| Source {
                kind,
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
        // A device's battery never makes the machine one with a battery.
        let own: Vec<Source> = sources
            .iter()
            .filter(|source| source.scope == Scope::System)
            .copied()
            .collect();
        prop_assert_eq!(Supply::of(&own), supply);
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
