// SPDX-License-Identifier: Apache-2.0

//! The batteries' fuel gauge (rulebook R21.4): the time until empty and
//! until full, from the readings of a machine's sysfs, and the charge
//! limit told apart from any other reason a battery does not charge.
//!
//! Oracles: the kernel's power-supply ABI
//! (`Documentation/ABI/testing/sysfs-class-power`) for what each file
//! says, and `UPower`'s method (master, `src/up-device-battery.c`) for the
//! time: what is left divided by the rate now, a rate of 0.01 W or less
//! none, one above 300 W none, and none for ten seconds after a
//! discontinuity. Every number below is worked out by hand from those.

mod common;

use std::path::Path;
use std::time::Duration;

use atomos_power::critical::Moment;
use atomos_power::gauge::{DISTRUST, Flow, Gauge, Gauged, Reading, Unit};
use atomos_power::supply::{
    Amount, ChargeType, Control, Kind, Place, Scope, Source, Status, Supply, listed,
};
use proptest::prelude::*;

/// A moment `seconds` after the boot, the machine never suspended.
fn at(seconds: u64) -> Moment {
    Moment {
        boot: Duration::from_secs(seconds),
        awake: Duration::from_secs(seconds),
    }
}

/// Battery `name`'s `uevent` under the sysfs `root`, where the test
/// laptop's kernel lays it (`common::placed`), its type and these `lines`,
/// each a `POWER_SUPPLY_` key's.
fn battery(root: &Path, name: &str, lines: &[&str]) {
    common::placed(root, name);
    let mut text =
        format!("DEVTYPE=power_supply\nPOWER_SUPPLY_NAME={name}\nPOWER_SUPPLY_TYPE=Battery\n");
    for line in lines {
        text.push_str("POWER_SUPPLY_");
        text.push_str(line);
        text.push('\n');
    }
    common::write(root, format!("class/power_supply/{name}/uevent"), &text);
}

/// The file `file` of battery `name`'s charge control under `root`.
fn control(root: &Path, name: &str, file: &str, text: &str) {
    common::placed(root, name);
    common::write(root, format!("class/power_supply/{name}/{file}"), text);
}

/// What the sysfs under `root` reads as, every file understood.
fn tree_reading(root: &Path) -> Reading {
    let listed = listed(root);
    assert!(listed.unread.is_empty(), "{:?}", listed.unread);
    Reading::of(&listed.sources)
}

/// What a gauge that trusts every rate at once says of the sysfs under
/// `root`.
fn gauged(root: &Path) -> Gauged {
    Gauge::new(Duration::ZERO).read(&tree_reading(root), at(0))
}

/// What a gauge that trusts every rate at once says of one battery of
/// these `lines`.
fn one(lines: &[&str]) -> Gauged {
    let root = common::directory();
    battery(root.path(), "BAT0", lines);
    gauged(root.path())
}

/// Verifies: R21.4 (time left). Technique: example, the test laptop's own
/// supplies. Oracle: the kernel's ABI -- a battery `Not charging` flows
/// neither way, and a battery that offers no charge control has no limit.
#[test]
fn the_test_laptop_at_rest_on_mains_says_no_time_and_no_limit() {
    let root = common::directory();
    common::copied("hp-elitebook-650-g10", root.path());
    let reading = tree_reading(root.path());
    assert_eq!(reading.flow, Flow::Neither);
    assert!(!reading.drains);
    let store = reading.store.expect("its energy");
    assert_eq!(
        (store.unit, store.now, store.full, store.target),
        (Unit::Energy, 33_663_000, 33_917_000, 33_917_000)
    );
    let mut gauge = Gauge::new(DISTRUST);
    assert_eq!(gauge.read(&reading, at(0)), Gauged::UNKNOWN);
    // At rest nothing is waited for.
    assert_eq!(gauge.trusted(), None);
}

/// Verifies: R21.4 and REQ-POWER-23 -- the time to empty is the time the
/// machine still runs on its batteries. Technique: example, the test
/// laptop's own lines with its battery discharging beside its adapter
/// online, and the same battery discharged by its firmware down to an
/// 80 % limit. Oracle: decision 0448 -- a charger too weak for the load
/// leaves the machine on battery, and the time is said; a firmware's own
/// discharge to its limit does not, and none is said, while the flow
/// stays the battery's own, so that the service still looks each minute.
#[test]
fn a_time_to_empty_is_said_beside_a_weak_charger_and_not_down_to_a_limit() {
    let root = common::directory();
    common::copied("hp-elitebook-650-g10", root.path());
    let place = "class/power_supply/BAT0/uevent";
    // The laptop's lines, discharging at 6.5 W: 33.663 Wh less the
    // 0.847925 Wh (2.5 % of 33.917 Wh, rounded up) at which it reads 2 %,
    // 32.815075 Wh, last 18,174.5 s, cut to the whole second.
    let captured = common::read(root.path(), place);
    common::write(
        root.path(),
        place,
        &captured
            .replace("STATUS=Not charging", "STATUS=Discharging")
            .replace("POWER_NOW=0", "POWER_NOW=6500000"),
    );
    let reading = tree_reading(root.path());
    assert_eq!((reading.flow, reading.drains), (Flow::Discharging, true));
    assert_eq!(
        gauged(root.path()).to_empty.map(|time| time.as_secs()),
        Some(18_174)
    );
    // Its firmware discharges it to a limit of 80 %, the adapter online:
    // the charge flows out, the machine does not run on it.
    control(root.path(), "BAT0", "charge_control_end_threshold", "80\n");
    let reading = tree_reading(root.path());
    assert_eq!((reading.flow, reading.drains), (Flow::Discharging, false));
    assert_eq!(
        gauged(root.path()),
        Gauged {
            limit: Some(80),
            ..Gauged::UNKNOWN
        }
    );
    // The adapter gone, nothing else powers it: the time again.
    common::write(
        root.path(),
        "class/power_supply/AC/uevent",
        "POWER_SUPPLY_NAME=AC\nPOWER_SUPPLY_TYPE=Mains\nPOWER_SUPPLY_ONLINE=0\n",
    );
    assert!(tree_reading(root.path()).drains);
    assert!(gauged(root.path()).to_empty.is_some());
}

/// Verifies: R21.4. Technique: example per way a battery says its rate.
/// Oracle: the kernel's ABI units (µWh and µW, µAh and µA, µV), the time
/// worked out by hand to the 2 % the machine powers itself off at.
#[test]
fn the_time_to_empty_is_what_is_left_above_the_power_off_by_the_rate_now() {
    // 28.75 Wh above the 1.25 Wh that reads 2 % at 10 W: 2.875 h.
    let energy = one(&[
        "STATUS=Discharging",
        "ENERGY_FULL=50000000",
        "ENERGY_NOW=30000000",
        "POWER_NOW=10000000",
    ]);
    assert_eq!(energy.to_empty, Some(Duration::from_secs(10_350)));
    assert_eq!(energy.to_full, None);
    // A current and a voltage are a power: 1 A at 12 V, 12 W.
    let multiplied = one(&[
        "STATUS=Discharging",
        "ENERGY_FULL=50000000",
        "ENERGY_NOW=30000000",
        "CURRENT_NOW=1000000",
        "VOLTAGE_NOW=12000000",
    ]);
    assert_eq!(multiplied.to_empty, Some(Duration::from_secs(8_625)));
    // A battery that counts charge: 2.9 Ah above 2.5 % at 1.5 A, the
    // current negative as some drivers say a discharge.
    let charge = one(&[
        "STATUS=Discharging",
        "CHARGE_FULL=4000000",
        "CHARGE_NOW=3000000",
        "CURRENT_NOW=-1500000",
        "VOLTAGE_NOW=11000000",
    ]);
    assert_eq!(charge.to_empty, Some(Duration::from_mins(116)));
    // The same battery saying its power: 16.5 W at 11 V is 1.5 A.
    let divided = one(&[
        "STATUS=Discharging",
        "CHARGE_FULL=4000000",
        "CHARGE_NOW=3000000",
        "POWER_NOW=16500000",
        "VOLTAGE_NOW=11000000",
    ]);
    assert_eq!(divided.to_empty, Some(Duration::from_mins(116)));
    // Below the power-off the time is nought.
    let below = one(&[
        "STATUS=Discharging",
        "ENERGY_FULL=50000000",
        "ENERGY_NOW=500000",
        "POWER_NOW=10000000",
    ]);
    assert_eq!(below.to_empty, Some(Duration::ZERO));
}

/// Verifies: R21.4, "no time where the supply reports no rate". Technique:
/// boundary values of the rate. Oracle: `UPower`'s bounds, more than 0.01 W
/// and at most 300 W.
#[test]
fn no_time_is_said_without_a_rate_to_believe() {
    let discharging = |rate: &str| {
        one(&[
            "STATUS=Discharging",
            "ENERGY_FULL=50000000",
            "ENERGY_NOW=30000000",
            rate,
        ])
        .to_empty
    };
    assert_eq!(discharging("POWER_NOW=10000"), None);
    assert_eq!(
        discharging("POWER_NOW=10001"),
        Some(Duration::from_secs(103_500_000_000 / 10_001))
    );
    assert_eq!(
        discharging("POWER_NOW=300000000"),
        Some(Duration::from_secs(345))
    );
    assert_eq!(discharging("POWER_NOW=300000001"), None);
    assert_eq!(discharging("CYCLE_COUNT=198"), None);
    // A current without a voltage is no power to bound.
    assert_eq!(
        one(&[
            "STATUS=Discharging",
            "CHARGE_FULL=4000000",
            "CHARGE_NOW=3000000",
            "CURRENT_NOW=1500000",
        ])
        .to_empty,
        None
    );
    // A battery whose voltage is nought converts nothing.
    assert_eq!(
        one(&[
            "STATUS=Discharging",
            "CHARGE_FULL=4000000",
            "CHARGE_NOW=3000000",
            "POWER_NOW=16500000",
            "VOLTAGE_NOW=0",
        ])
        .to_empty,
        None
    );
}

/// Verifies: R21.4 and the charge limit (`charge_control_end_threshold`).
/// Technique: example. Oracle: the time worked out by hand -- to full,
/// and to the limit where the charging stops below a hundred.
#[test]
fn the_time_to_full_is_counted_to_the_charge_limit() {
    let root = common::directory();
    common::mains(root.path(), true);
    battery(
        root.path(),
        "BAT0",
        &[
            "STATUS=Charging",
            "ENERGY_FULL=50000000",
            "ENERGY_NOW=20000000",
            "POWER_NOW=25000000",
        ],
    );
    // 30 Wh at 25 W: 1.2 h.
    let full = gauged(root.path());
    assert_eq!(
        full,
        Gauged {
            limit: None,
            held: false,
            to_empty: None,
            to_full: Some(Duration::from_mins(72)),
        }
    );
    // 20 Wh to 80 % at 25 W: 0.8 h, and the limit said with it.
    control(root.path(), "BAT0", "charge_control_end_threshold", "80\n");
    assert_eq!(
        gauged(root.path()),
        Gauged {
            limit: Some(80),
            to_full: Some(Duration::from_mins(48)),
            ..full
        }
    );
    // Above its limit a charging battery is at it.
    battery(
        root.path(),
        "BAT0",
        &[
            "STATUS=Charging",
            "ENERGY_FULL=50000000",
            "ENERGY_NOW=45000000",
            "POWER_NOW=25000000",
        ],
    );
    assert_eq!(gauged(root.path()).to_full, Some(Duration::ZERO));
}

/// Verifies: R21.4, several batteries as one. Technique: example of two
/// batteries, one discharging, one at rest, and of two that count in
/// different units. Oracle: the sums worked out by hand, as `UPower`'s
/// composite device sums them.
#[test]
fn several_batteries_are_summed_in_one_unit_or_not_at_all() {
    let root = common::directory();
    battery(
        root.path(),
        "BAT0",
        &[
            "STATUS=Discharging",
            "ENERGY_FULL=50000000",
            "ENERGY_NOW=20000000",
            "POWER_NOW=10000000",
        ],
    );
    battery(
        root.path(),
        "BAT1",
        &[
            "STATUS=Not charging",
            "ENERGY_FULL=40000000",
            "ENERGY_NOW=30000000",
            "POWER_NOW=0",
        ],
    );
    // 50 Wh of 90, 2.25 Wh the power-off's, at 10 W: 4.775 h.
    assert_eq!(
        gauged(root.path()).to_empty,
        Some(Duration::from_secs(17_190))
    );
    battery(
        root.path(),
        "BAT1",
        &[
            "STATUS=Not charging",
            "CHARGE_FULL=4000000",
            "CHARGE_NOW=3000000",
            "CURRENT_NOW=0",
            "VOLTAGE_NOW=11000000",
        ],
    );
    let mixed = tree_reading(root.path());
    assert_eq!((mixed.flow, mixed.store), (Flow::Discharging, None));
    assert_eq!(gauged(root.path()), Gauged::UNKNOWN);
    // One charging while the other discharges flows neither way.
    battery(
        root.path(),
        "BAT1",
        &[
            "STATUS=Charging",
            "ENERGY_FULL=40000000",
            "ENERGY_NOW=30000000",
        ],
    );
    assert_eq!(tree_reading(root.path()).flow, Flow::Neither);
}

/// Verifies: the charge limit told apart from "not charging" (clarity
/// round 14, X14-2). Technique: partition by the charge control's files.
/// Oracle: the kernel's ABI -- the end threshold stops the charging, the
/// start threshold starts it again below, `charge_behaviour` other than
/// `auto` stops it for another reason.
#[test]
fn a_battery_held_at_its_charge_limit_is_told_apart_from_one_not_charging() {
    let root = common::directory();
    common::mains(root.path(), true);
    let at_rest = |percent: u64| {
        battery(
            root.path(),
            "BAT0",
            &[
                "STATUS=Not charging",
                "ENERGY_FULL=50000000",
                &format!("ENERGY_NOW={}", percent * 500_000),
                "POWER_NOW=0",
            ],
        );
    };
    // Without a threshold: not charging, no limit.
    at_rest(80);
    assert_eq!(gauged(root.path()), Gauged::UNKNOWN);
    // At its end threshold, 80: held there.
    control(root.path(), "BAT0", "charge_control_end_threshold", "80\n");
    let held = Gauged {
        limit: Some(80),
        held: true,
        to_empty: None,
        to_full: None,
    };
    assert_eq!(gauged(root.path()), held);
    // At 77, its charging to start again below 75: still held at 80.
    at_rest(77);
    control(
        root.path(),
        "BAT0",
        "charge_control_start_threshold",
        "75\n",
    );
    assert_eq!(gauged(root.path()), held);
    // At 70, below the start: not charging for another reason.
    at_rest(70);
    let other = Gauged {
        held: false,
        ..held
    };
    assert_eq!(gauged(root.path()), other);
    // Its charging inhibited: not held at the limit, whatever the charge.
    at_rest(80);
    control(
        root.path(),
        "BAT0",
        "charge_behaviour",
        "auto [inhibit-charge] force-discharge\n",
    );
    assert_eq!(gauged(root.path()), other);
    control(
        root.path(),
        "BAT0",
        "charge_behaviour",
        "[auto] inhibit-charge\n",
    );
    assert_eq!(gauged(root.path()), held);
    // An end threshold of a hundred is no limit.
    control(root.path(), "BAT0", "charge_control_end_threshold", "100\n");
    assert_eq!(gauged(root.path()), Gauged::UNKNOWN);
    // A battery that says only its capacity is held by it, and its end
    // threshold is the limit.
    let root = common::directory();
    battery(root.path(), "BAT0", &["STATUS=Not charging", "CAPACITY=80"]);
    control(root.path(), "BAT0", "charge_control_end_threshold", "80\n");
    assert_eq!(gauged(root.path()), held);
    // Two such batteries with different limits have none together.
    battery(root.path(), "BAT1", &["STATUS=Not charging", "CAPACITY=60"]);
    control(root.path(), "BAT1", "charge_control_end_threshold", "60\n");
    assert_eq!(
        gauged(root.path()),
        Gauged {
            limit: None,
            ..held
        }
    );
}

/// Verifies: the charge type keeps the thresholds in force or idle, and
/// a battery without a start threshold is held a percent below its end.
/// Technique: partition by `charge_types` and `charge_type`, boundary
/// values below the end. Oracle: the kernel's ABI -- `Custom` charges by
/// the thresholds, every other type by the firmware's own way.
#[test]
fn a_charge_limit_is_in_force_only_where_the_battery_charges_by_it() {
    let root = common::directory();
    common::mains(root.path(), true);
    let at_rest = |percent: u64| {
        battery(
            root.path(),
            "BAT0",
            &[
                "STATUS=Not charging",
                "ENERGY_FULL=50000000",
                &format!("ENERGY_NOW={}", percent * 500_000),
            ],
        );
    };
    let held = Gauged {
        limit: Some(80),
        held: true,
        to_empty: None,
        to_full: None,
    };
    // No start threshold: held down to a percent below the end.
    control(root.path(), "BAT0", "charge_control_end_threshold", "80\n");
    at_rest(79);
    assert_eq!(gauged(root.path()), held);
    at_rest(78);
    assert_eq!(
        gauged(root.path()),
        Gauged {
            held: false,
            ..held
        }
    );
    // A Dell's stored thresholds while it charges by its standard way.
    at_rest(80);
    control(root.path(), "BAT0", "charge_type", "Standard\n");
    assert_eq!(gauged(root.path()), Gauged::UNKNOWN);
    control(root.path(), "BAT0", "charge_type", "Custom\n");
    assert_eq!(gauged(root.path()), held);
    // The newer file wins where both are offered.
    control(
        root.path(),
        "BAT0",
        "charge_types",
        "Standard Adaptive [Long Life] Custom\n",
    );
    let sources = listed(root.path()).sources;
    assert_eq!(
        sources
            .iter()
            .find(|source| source.kind == Kind::Battery)
            .and_then(|battery| battery.control.charge_type),
        Some(ChargeType::LongLife)
    );
    assert_eq!(gauged(root.path()), Gauged::UNKNOWN);
}

/// Verifies: a start threshold of nought, or at or above the end, is no
/// start (review of batterytime, finding 2). Technique: boundary values
/// of the start. Oracle: the kernel's ABI and `thinkpad_acpi`, which says
/// the firmware's own start as 0 -- a battery too cold to charge at 35 %
/// is not held at its 80 % limit.
#[test]
fn a_start_threshold_of_nought_or_past_the_end_is_no_start() {
    let root = common::directory();
    common::mains(root.path(), true);
    let at_rest = |percent: u64| {
        battery(
            root.path(),
            "BAT0",
            &[
                "STATUS=Not charging",
                "ENERGY_FULL=50000000",
                &format!("ENERGY_NOW={}", percent * 500_000),
            ],
        );
    };
    let held = Gauged {
        limit: Some(80),
        held: true,
        to_empty: None,
        to_full: None,
    };
    let other = Gauged {
        held: false,
        ..held
    };
    control(root.path(), "BAT0", "charge_control_end_threshold", "80\n");
    for start in ["0\n", "80\n", "95\n"] {
        control(root.path(), "BAT0", "charge_control_start_threshold", start);
        at_rest(35);
        assert_eq!(gauged(root.path()), other, "start {start}");
        at_rest(80);
        assert_eq!(gauged(root.path()), held, "start {start}");
        at_rest(79);
        assert_eq!(gauged(root.path()), held, "start {start}");
    }
    // A start of one is a start: held from 1 % on.
    control(root.path(), "BAT0", "charge_control_start_threshold", "1\n");
    at_rest(35);
    assert_eq!(gauged(root.path()), held);
}

/// Verifies: several batteries' time to full is what each still takes to
/// its own limit, summed (review of batterytime, finding 1). Technique:
/// example of two 24 Wh batteries, one held above its lowered limit of
/// 60 % at 80 %, the other charging from 40 % at 10 W. Oracle: the time
/// worked out by hand, BAT1's 4.8 Wh to its 60 % at 10 W, 0.48 h -- not
/// nought, which the sums of both batteries' targets and charges say.
#[test]
fn a_battery_above_its_limit_hides_nothing_another_still_charges() {
    let root = common::directory();
    common::mains(root.path(), true);
    battery(
        root.path(),
        "BAT0",
        &[
            "STATUS=Not charging",
            "ENERGY_FULL=24000000",
            "ENERGY_NOW=19200000",
            "POWER_NOW=0",
        ],
    );
    battery(
        root.path(),
        "BAT1",
        &[
            "STATUS=Charging",
            "ENERGY_FULL=24000000",
            "ENERGY_NOW=9600000",
            "POWER_NOW=10000000",
        ],
    );
    for name in ["BAT0", "BAT1"] {
        control(root.path(), name, "charge_control_end_threshold", "60\n");
    }
    let reading = tree_reading(root.path());
    let store = reading.store.expect("their energy");
    assert_eq!(store.target, store.now);
    assert_eq!(store.missing, 4_800_000);
    assert_eq!(
        gauged(root.path()).to_full,
        Some(Duration::from_secs(1_728))
    );
}

/// Verifies: several batteries -- one at rest that says no rate adds
/// nought, as an ACPI battery leaves `POWER_NOW` out where its firmware
/// does not know it. Technique: example. Oracle: `UPower`'s composite
/// device; the time worked out by hand, 47.75 Wh above 2.5 % of 90 Wh at
/// 10 W, 4.775 h.
#[test]
fn a_battery_at_rest_without_a_rate_adds_nought_to_the_others() {
    let root = common::directory();
    battery(
        root.path(),
        "BAT0",
        &[
            "STATUS=Discharging",
            "ENERGY_FULL=50000000",
            "ENERGY_NOW=20000000",
            "POWER_NOW=10000000",
        ],
    );
    battery(
        root.path(),
        "BAT1",
        &[
            "STATUS=Unknown",
            "ENERGY_FULL=40000000",
            "ENERGY_NOW=30000000",
        ],
    );
    assert_eq!(
        gauged(root.path()).to_empty,
        Some(Duration::from_secs(17_190))
    );
    // One that discharges without a rate leaves the time unknown.
    battery(
        root.path(),
        "BAT1",
        &[
            "STATUS=Discharging",
            "ENERGY_FULL=40000000",
            "ENERGY_NOW=30000000",
        ],
    );
    assert_eq!(gauged(root.path()).to_empty, None);
}

/// Verifies: "no time while the rate is not yet steady" (`UPower`'s
/// distrust). Technique: state transitions of the gauge -- the first
/// reading, the flow turned, a suspend, a rest. Oracle: `UPower`'s
/// `UP_DAEMON_DISTRUST_RATE_TIMEOUT`, ten seconds.
#[test]
fn no_time_is_said_for_ten_seconds_after_a_discontinuity() {
    let root = common::directory();
    let discharging = [
        "STATUS=Discharging",
        "ENERGY_FULL=50000000",
        "ENERGY_NOW=30000000",
        "POWER_NOW=10000000",
    ];
    battery(root.path(), "BAT0", &discharging);
    let unplugged = tree_reading(root.path());
    let mut gauge = Gauge::new(DISTRUST);
    let first = gauge.read(&unplugged, at(0));
    assert_eq!(first.to_empty, None);
    assert_eq!(gauge.trusted(), Some(at(10).boot));
    assert_eq!(gauge.read(&unplugged, at(9)).to_empty, None);
    assert_eq!(gauge.trusted(), Some(at(10).boot));
    let steady = Some(Duration::from_secs(10_350));
    assert_eq!(gauge.read(&unplugged, at(10)).to_empty, steady);
    assert_eq!(gauge.trusted(), None);
    assert_eq!(gauge.read(&unplugged, at(70)).to_empty, steady);
    // Plugged in: the flow turned.
    battery(
        root.path(),
        "BAT0",
        &[
            "STATUS=Charging",
            "ENERGY_FULL=50000000",
            "ENERGY_NOW=30000000",
            "POWER_NOW=20000000",
        ],
    );
    let plugged = tree_reading(root.path());
    assert_eq!(gauge.read(&plugged, at(71)).to_full, None);
    assert_eq!(gauge.trusted(), Some(at(81).boot));
    assert_eq!(
        gauge.read(&plugged, at(81)).to_full,
        Some(Duration::from_hours(1))
    );
    // Suspended for a hundred seconds: a discontinuity, the flow the same.
    let woke = Moment {
        boot: at(200).boot,
        awake: at(100).awake,
    };
    assert_eq!(gauge.read(&plugged, woke).to_full, None);
    assert_eq!(gauge.trusted(), Some(at(210).boot));
    // At rest nothing is to be trusted, and nothing waited for.
    common::write(
        root.path(),
        "class/power_supply/BAT0/uevent",
        "POWER_SUPPLY_TYPE=Battery\n",
    );
    gauge.read(&tree_reading(root.path()), at(205));
    assert_eq!(gauge.trusted(), None);
}

/// The sysfs trees of a laptop unplugged at its 60th second, after the
/// kernel's ABI and `UPower`'s premise that a firmware says the rate
/// before a plug or an unplug for a while: charging at 25 W, then
/// discharging while the firmware still says 25 W for five seconds, then
/// its own 10 W. Each step: its second, and its battery's lines.
const UNPLUGGED: [(u64, [&str; 4]); 5] = [
    (
        0,
        [
            "STATUS=Charging",
            "ENERGY_FULL=50000000",
            "ENERGY_NOW=30000000",
            "POWER_NOW=25000000",
        ],
    ),
    (
        60,
        [
            "STATUS=Discharging",
            "ENERGY_FULL=50000000",
            "ENERGY_NOW=30000000",
            "POWER_NOW=25000000",
        ],
    ),
    (
        65,
        [
            "STATUS=Discharging",
            "ENERGY_FULL=50000000",
            "ENERGY_NOW=29990000",
            "POWER_NOW=10000000",
        ],
    ),
    (
        70,
        [
            "STATUS=Discharging",
            "ENERGY_FULL=50000000",
            "ENERGY_NOW=29980000",
            "POWER_NOW=10000000",
        ],
    ),
    (
        130,
        [
            "STATUS=Discharging",
            "ENERGY_FULL=50000000",
            "ENERGY_NOW=29810000",
            "POWER_NOW=10000000",
        ],
    ),
];

/// Every time to empty a gauge distrusting the rate `distrust` says
/// through [`UNPLUGGED`], each read from its sysfs tree.
fn through_the_unplug(distrust: Duration) -> Vec<Duration> {
    let root = common::directory();
    common::mains(root.path(), true);
    let mut gauge = Gauge::new(distrust);
    let mut said = Vec::new();
    for (second, lines) in UNPLUGGED {
        common::mains(root.path(), second == 0);
        battery(root.path(), "BAT0", &lines);
        said.extend(gauge.read(&tree_reading(root.path()), at(second)).to_empty);
    }
    said
}

/// Verifies: R21.4 -- the time said after an unplug is the battery's own.
/// Technique: claim over sysfs trees, with its breaker. Oracle: the steady
/// time worked out by hand, 28.75 Wh above 2.5 % at 10 W, 2.875 h, each time said
/// within a tenth of it; the breaker, the distrust removed, says the
/// charger's 25 W as the discharge -- 1.15 h -- beyond it.
#[test]
fn after_an_unplug_only_the_battery_s_own_rate_says_the_time() {
    let steady = 10_350.0_f64;
    let within = |time: &Duration| (time.as_secs_f64() - steady).abs() <= steady / 10.0;
    let said = through_the_unplug(DISTRUST);
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(said.iter().all(within), "{said:?}");
    // The breaker: the distrust removed.
    let broken = through_the_unplug(Duration::ZERO);
    assert_eq!(broken.first(), Some(&Duration::from_mins(69)));
    assert!(!broken.iter().all(within), "{broken:?}");
}

/// A battery proptest makes: the machine's own, of any status, in energy
/// or charge, saying any rate and charge control.
fn any_battery() -> impl Strategy<Value = Source> {
    let amount = proptest::option::of(
        (0_u64..200_000_000, 1_u64..200_000_000).prop_map(|(now, full)| Amount { now, full }),
    );
    let rate = proptest::option::of(0_u64..400_000_000);
    let percent = proptest::option::of(0_u8..=100);
    (
        proptest::option::of(prop_oneof![
            Just(Status::Charging),
            Just(Status::Discharging),
            Just(Status::NotCharging),
            Just(Status::Full),
        ]),
        amount.clone(),
        amount,
        (rate.clone(), rate, proptest::option::of(0_u64..20_000_000)),
        (percent.clone(), percent.clone(), percent),
    )
        .prop_map(
            |(status, energy, charge, (power, current, voltage), (capacity, start, end))| Source {
                kind: Kind::Battery,
                place: Place::Machine,
                scope: Scope::System,
                online: None,
                present: Some(true),
                status,
                capacity,
                energy,
                charge,
                power,
                current,
                voltage,
                control: Control {
                    start,
                    end,
                    ..Control::NONE
                },
            },
        )
}

/// One battery discharging `now` of `full` µWh at `power` µW, read.
fn discharging(now: u64, full: u64, power: u64) -> Reading {
    Reading::of(&[draining(now, full, power)])
}

/// One battery discharging `now` of `full` µWh at `power` µW.
fn draining(now: u64, full: u64, power: u64) -> Source {
    Source {
        kind: Kind::Battery,
        place: Place::Machine,
        scope: Scope::System,
        online: None,
        present: Some(true),
        status: Some(Status::Discharging),
        capacity: None,
        energy: Some(Amount { now, full }),
        charge: None,
        power: Some(power),
        current: None,
        voltage: None,
        control: Control::NONE,
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R21.4. Technique: property, monotony. Oracle: at a fixed
    /// rate less energy lasts no longer.
    #[test]
    fn the_time_to_empty_falls_as_the_energy_falls_at_a_fixed_rate(
        full in 1_000_000_u64..200_000_000,
        power in 10_001_u64..=300_000_000,
        (more, less) in (0_u64..=1000, 0_u64..=1000),
    ) {
        let (more, less) = (more.max(less), more.min(less));
        let share = |part: u64| full * part / 1000;
        let mut gauge = Gauge::new(Duration::ZERO);
        let longer = gauge.read(&discharging(share(more), full, power), at(0)).to_empty;
        let shorter = gauge.read(&discharging(share(less), full, power), at(60)).to_empty;
        prop_assert!(shorter <= longer, "{shorter:?} after {longer:?}");
        prop_assert!(shorter.is_some());
    }

    /// Verifies: "no time while the rate is not yet steady or where the
    /// supply reports no rate". Technique: property over any rate and any
    /// moment within the distrust. Oracle: `UPower`'s bounds and distrust.
    #[test]
    fn no_time_without_a_steady_rate(
        now in 0_u64..50_000_000,
        power in 0_u64..u64::MAX,
        within in 0_u64..10_000,
    ) {
        let reading = discharging(now, 50_000_000, power);
        let mut gauge = Gauge::new(DISTRUST);
        let early = Moment {
            boot: Duration::from_millis(within),
            awake: Duration::from_millis(within),
        };
        prop_assert_eq!(gauge.read(&reading, Moment::BOOT).to_empty, None);
        prop_assert_eq!(gauge.read(&reading, early).to_empty, None);
        let steady = gauge.read(&reading, at(10)).to_empty;
        prop_assert_eq!(steady.is_some(), power > 10_000 && power <= 300_000_000);
    }

    /// Verifies: R21.4. Technique: property, the ends. Oracle: at the
    /// power-off's 2 % nothing is left to empty, at the limit nothing to
    /// charge.
    #[test]
    fn full_and_empty_are_nought_at_the_ends(
        full in 100_u64..200_000_000,
        end in 1_u8..=100,
        power in 10_001_u64..=300_000_000,
    ) {
        // The least energy the service does not read as empty: 2.5 % of
        // full, rounded up, as its percent rounds to the nearest.
        let least = (full * 5).div_ceil(200);
        let mut gauge = Gauge::new(Duration::ZERO);
        prop_assert!(Supply::of(&[draining(least - 1, full, power)]).empty());
        prop_assert!(!Supply::of(&[draining(least, full, power)]).empty());
        for now in [least - 1, least] {
            prop_assert_eq!(
                gauge.read(&discharging(now, full, power), at(0)).to_empty,
                Some(Duration::ZERO)
            );
        }
        let more = least + 1_000_000;
        prop_assert_eq!(
            gauge.read(&discharging(more, full, power), at(0)).to_empty,
            Some(Duration::from_secs(3_600_000_000 / power))
        );
        let target = full * u64::from(end) / 100;
        let charging = Reading::of(&[Source {
            status: Some(Status::Charging),
            energy: Some(Amount { now: target, full }),
            power: Some(power),
            control: Control { end: Some(end), ..Control::NONE },
            ..battery_at_rest()
        }]);
        prop_assert_eq!(gauge.read(&charging, at(60)).to_full, Some(Duration::ZERO));
    }

    /// Verifies: §5d rule 41 for the gauge. Technique: property, the
    /// batteries shuffled. Oracle: the reading of the same batteries in
    /// their first order; and the bounds of what a reading says.
    #[test]
    fn the_order_batteries_are_listed_in_changes_nothing(
        (sources, shuffled) in proptest::collection::vec(any_battery(), 0..5)
            .prop_flat_map(|sources| (Just(sources.clone()), Just(sources).prop_shuffle())),
    ) {
        let reading = Reading::of(&sources);
        prop_assert_eq!(reading, Reading::of(&shuffled));
        prop_assert!(reading.limit.is_none_or(|limit| limit < 100));
        // Each battery's own way to its target: never less than the
        // sums' difference, nor more than their target.
        if let Some(store) = reading.store {
            prop_assert!(store.missing >= store.target.saturating_sub(store.now));
            prop_assert!(store.missing <= store.target);
        }
        prop_assert!(!reading.held || reading.flow == Flow::Neither);
        let gauged = Gauge::new(Duration::ZERO).read(&reading, at(0));
        prop_assert!(gauged.to_empty.is_none() || reading.flow == Flow::Discharging);
        prop_assert!(gauged.to_empty.is_none() || reading.drains);
        prop_assert!(gauged.to_full.is_none() || reading.flow == Flow::Charging);
    }
}

/// A battery of the machine's own that says nothing but its type.
fn battery_at_rest() -> Source {
    Source {
        kind: Kind::Battery,
        place: Place::Machine,
        scope: Scope::System,
        online: None,
        present: Some(true),
        status: None,
        capacity: None,
        energy: None,
        charge: None,
        power: None,
        current: None,
        voltage: None,
        control: Control::NONE,
    }
}
