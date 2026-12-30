// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's reader of `de.ts13.atomos.Power` held to the power service's
//! own code (decision 0215, the coordinator's decision 4 of settingsd1's
//! fix round): every state below is written by `atomos_power::interface`
//! from the service's own policy, in atomos-power-interface's form -- no copy of its schema -- and read by
//! `Power::of`, so that a field the service renames or retypes fails here.

use atomos_json::{Map, Value};
use atomos_power::critical::{AGAIN, Critical, HOLD, Moment};
use atomos_power::gauge::Gauged;
use atomos_power::interface::state;
use atomos_power::policy::{Hold, Policy};
use atomos_power::supply::{Battery, Supply};
use atomos_power_interface::Refusal;
use atomos_power_interface::profile::Profile;
use atomos_power_interface::state::Degraded;
use atomos_settingsd::power::{Malformed, Power, Saver, Warning};

/// A supply on mains or not, with a battery at `percent` (none where it
/// says none), charging or not.
fn supply(mains: bool, percent: Option<u8>, charging: bool) -> Supply {
    Supply {
        mains,
        outside: mains,
        battery: Some(Battery { percent, charging }),
    }
}

/// The parameters of the reply the service sends of `policy`, as
/// `GetState` and `Subscribe` both carry it.
fn replied(policy: &Policy) -> Map<String, Value> {
    state(policy, &[], &[], false, false, &Gauged::UNKNOWN)
        .reply()
        .parameters
}

/// What the daemon reads of the reply the service sends of `policy`.
fn read(policy: &Policy) -> Power {
    Power::of(&replied(policy)).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn a_laptop_on_its_battery_is_read_with_its_charge_and_its_warning() {
    let power = read(&Policy::new(
        Profile::Balanced,
        Profile::ALL.to_vec(),
        supply(false, Some(64), false),
    ));
    assert_eq!(
        power,
        Power {
            mains: false,
            percent: Some(64),
            charging: false,
            saver: Saver::Off,
            powering_off: false,
        }
    );
    assert!(power.on_battery());
    assert_eq!(power.warning(), Warning::None);
}

/// Verifies: REQ-POWER-23 as the daemon reads it (decision 0448) -- a
/// charger too weak for the load, online while the battery discharges, is
/// on battery, and warned of at the service's levels; the idle policy's
/// delay, the notices and `OnBattery` all take `Power::on_battery`, which
/// follows the service's `mains` where the charge is known and no battery
/// charges. Technique: boundary values of the charge, the supply
/// read by the service's own reader from its `uevent` files. Oracle: the
/// decision and `UPower`'s levels.
#[test]
fn a_battery_draining_beside_a_weak_charger_is_on_battery_and_warned_of() {
    // Each supply the machine's own, its device placed in the machine by
    // its firmware, as the service's listing finds the laptop's.
    let uevent = |file: &str| atomos_power::supply::Source {
        place: atomos_power::supply::Place::Machine,
        ..atomos_power::supply::read(file.as_bytes())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let at = |percent: u8| {
        let supply = Supply::of(&[
            uevent("POWER_SUPPLY_TYPE=USB\nPOWER_SUPPLY_ONLINE=1\n"),
            uevent(&format!(
                "POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS=Discharging\n\
                 POWER_SUPPLY_CAPACITY={percent}\n"
            )),
        ]);
        assert!(supply.outside && !supply.mains, "{supply:?}");
        let mut critical = Critical::new(HOLD, AGAIN);
        critical.read(supply, Moment::BOOT);
        let state = state(
            &Policy::new(Profile::Balanced, Profile::ALL.to_vec(), supply),
            &[],
            &[],
            false,
            critical.powering_off(),
            &Gauged::UNKNOWN,
        );
        Power::of(&state.reply().parameters)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    for (percent, warning) in [
        (21, Warning::None),
        (20, Warning::Low),
        (5, Warning::Critical),
        (2, Warning::Action),
    ] {
        let power = at(percent);
        assert!(power.on_battery() && !power.mains, "{percent}");
        assert_eq!(power.warning(), warning, "{percent}");
    }
}

#[test]
fn mains_charging_and_a_desktop_without_a_battery_warn_of_nothing() {
    let charging = read(&Policy::new(
        Profile::Balanced,
        Profile::ALL.to_vec(),
        supply(true, Some(4), true),
    ));
    assert_eq!((charging.mains, charging.charging), (true, true));
    assert!(!charging.on_battery());
    assert_eq!(charging.warning(), Warning::None);
    let desktop = read(&Policy::new(
        Profile::Performance,
        Profile::ALL.to_vec(),
        Supply::MAINS,
    ));
    assert_eq!(
        desktop,
        Power {
            mains: true,
            percent: None,
            charging: false,
            saver: Saver::Off,
            powering_off: false,
        }
    );
}

#[test]
fn a_battery_that_says_no_charge_is_known_by_none() {
    // The service leaves the percent out where no battery says it.
    let unknown = read(&Policy::new(
        Profile::Balanced,
        Profile::ALL.to_vec(),
        supply(false, None, false),
    ));
    assert_eq!(unknown.percent, None);
    assert!(!unknown.on_battery());
    assert_eq!(unknown.warning(), Warning::None);
}

#[test]
fn power_saver_is_read_as_chosen_held_or_placed_for_the_battery() {
    let on_battery = supply(false, Some(50), false);
    // Chosen by the person.
    let chosen = read(&Policy::new(
        Profile::PowerSaver,
        Profile::ALL.to_vec(),
        on_battery,
    ));
    assert_eq!(chosen.saver, Saver::On);
    // Held by a program.
    let mut held = Policy::new(Profile::Balanced, Profile::ALL.to_vec(), on_battery);
    held.hold(
        1,
        Hold {
            profile: Profile::PowerSaver,
            application: "org.example.Player".to_owned(),
            reason: "a long film".to_owned(),
            uid: 1000,
        },
    )
    .unwrap_or_else(|refused| panic!("{refused:?}"));
    assert_eq!(read(&held).saver, Saver::On);
    // Placed by the service for the low battery: the one notice says it.
    let low = read(&Policy::new(
        Profile::Balanced,
        Profile::ALL.to_vec(),
        supply(false, Some(20), false),
    ));
    assert_eq!(low.saver, Saver::ForTheBattery);
    assert_eq!(low.warning(), Warning::Low);
    // Declined by the person's choice: no longer for the battery.
    let mut declined = Policy::new(
        Profile::Balanced,
        Profile::ALL.to_vec(),
        supply(false, Some(15), false),
    );
    declined
        .choose(Profile::Balanced)
        .unwrap_or_else(|refused| panic!("{refused:?}"));
    assert_eq!(read(&declined).saver, Saver::Off);
    // Placed where the hardware offers no power-saver: nothing is saved,
    // and nothing is said to be.
    let unoffered = read(&Policy::new(
        Profile::Balanced,
        vec![Profile::Balanced, Profile::Performance],
        supply(false, Some(10), false),
    ));
    assert_eq!(unoffered.saver, Saver::Off);
    assert!(!unoffered.saver.on());
}

#[test]
fn the_service_s_power_off_is_read_as_the_action_s_warning_and_its_end_as_none() {
    // The service's own action on its own readings: an empty battery held,
    // and power connected calling it off.
    let mut critical = Critical::new(HOLD, AGAIN);
    let empty = supply(false, Some(2), false);
    critical.read(empty, Moment::BOOT);
    let policy = Policy::new(Profile::Balanced, Profile::ALL.to_vec(), empty);
    let held = Power::of(
        &state(
            &policy,
            &[],
            &[],
            false,
            critical.powering_off(),
            &Gauged::UNKNOWN,
        )
        .reply()
        .parameters,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(held.powering_off);
    assert_eq!(held.warning(), Warning::Action);
    let plugged = supply(true, Some(2), true);
    critical.read(plugged, Moment::BOOT);
    let policy = Policy::new(Profile::Balanced, Profile::ALL.to_vec(), plugged);
    let called_off = Power::of(
        &state(
            &policy,
            &[],
            &[],
            false,
            critical.powering_off(),
            &Gauged::UNKNOWN,
        )
        .reply()
        .parameters,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!called_off.powering_off);
    assert_eq!(called_off.warning(), Warning::None);
}

#[test]
fn the_rest_of_the_state_is_passed_over() {
    // Degraded, defaults and the settings not met are the service's own
    // to show; the daemon reads past them.
    let policy = Policy::new(
        Profile::Performance,
        Profile::ALL.to_vec(),
        supply(false, Some(30), false),
    );
    let parameters = state(
        &policy,
        &[Degraded::Lap, Degraded::Heat],
        &[],
        true,
        false,
        &Gauged::UNKNOWN,
    )
    .reply()
    .parameters;
    let power =
        Power::of(&parameters).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!((power.percent, power.saver), (Some(30), Saver::Off));
}

#[test]
fn an_error_the_service_answers_carries_no_state() {
    for refused in [
        Refusal::NotOffered(Profile::Performance),
        Refusal::NotHeld(Profile::Balanced),
    ] {
        let reply = refused.reply();
        assert!(reply.error.is_some(), "{reply:?}");
        assert!(!reply.continues);
        assert_eq!(Power::of(&reply.parameters), Err(Malformed::Field("state")));
    }
}

#[test]
fn a_state_of_another_shape_is_refused_by_its_field() {
    // The service's state, each field of the daemon's broken in turn.
    let base = replied(&Policy::new(
        Profile::Balanced,
        Profile::ALL.to_vec(),
        supply(false, Some(50), false),
    ));
    let broken = |field: &str, value: Option<Value>| {
        let mut parameters = base.clone();
        let state = parameters
            .get_mut("state")
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("the service's state is an object"));
        match value {
            Some(value) => state.insert(field.to_owned(), value),
            None => state.remove(field),
        };
        Power::of(&parameters)
    };
    for field in ["mains", "profile", "lowBattery", "poweringOff"] {
        assert_eq!(broken(field, None), Err(Malformed::Field(field)), "{field}");
        assert_eq!(
            broken(field, Some(Value::from(7))),
            Err(Malformed::Field(field)),
            "{field}"
        );
    }
    assert_eq!(
        broken("battery", Some(Value::from(7))),
        Err(Malformed::Field("battery"))
    );
    for (battery, field) in [
        (
            atomos_json::json!({"percent": 101, "charging": false}),
            "battery.percent",
        ),
        (
            atomos_json::json!({"percent": -1, "charging": false}),
            "battery.percent",
        ),
        (
            atomos_json::json!({"percent": "full", "charging": false}),
            "battery.percent",
        ),
        (atomos_json::json!({"percent": 50}), "battery.charging"),
    ] {
        assert_eq!(
            broken("battery", Some(battery.clone())),
            Err(Malformed::Field(field)),
            "{battery}"
        );
    }
    // A battery the service leaves out, or writes as null, is none.
    assert_eq!(broken("battery", None).map(|power| power.percent), Ok(None));
    assert_eq!(
        broken("battery", Some(Value::Null)).map(|power| power.percent),
        Ok(None)
    );
    assert_eq!(Power::of(&Map::new()), Err(Malformed::Field("state")));
}

#[test]
fn the_daemon_asks_where_and_what_the_service_serves() {
    assert_eq!(
        atomos_settingsd::power::SOCKET,
        atomos_power_interface::SOCKET
    );
    assert_eq!(
        atomos_settingsd::power::INTERFACE,
        atomos_power_interface::INTERFACE
    );
    assert_eq!(
        atomos_settingsd::power::SUBSCRIBE,
        format!("{}.Subscribe", atomos_power_interface::INTERFACE)
    );
    let description = atomos_power_interface::DEFINITION.description();
    assert!(
        description.contains("method Subscribe() -> (state: State)"),
        "the service's interface names Subscribe"
    );
}
