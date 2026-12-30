// SPDX-License-Identifier: Apache-2.0

//! The state the service says of `de.ts13.atomos.Power` (decision 0202),
//! made from its policy, held to the interface crate's example, which
//! every reader of the state is held to too: the service's side of the
//! one definition. The calls read and the state's form are
//! atomos-power-interface's own tests.

use std::time::Duration;

use atomos_json::json;
use atomos_power::gauge::Gauged;
use atomos_power::interface::state;
use atomos_power::policy::Policy;
use atomos_power::supply::{Battery, Supply};
use atomos_power_interface::DEFINITION;
use atomos_power_interface::profile::Profile;
use atomos_power_interface::state::{Degraded, State};

/// Technique: example -- the interface's vector. Oracle: specification,
/// the description's `type State`, as the interface crate's example
/// writes it.
#[test]
fn a_battery_of_unknown_charge_and_a_held_back_performance_are_carried() {
    let policy = Policy::new(
        Profile::Balanced,
        Vec::new(),
        Supply {
            mains: true,
            outside: true,
            battery: Some(Battery {
                percent: None,
                charging: false,
            }),
        },
    );
    // The empty battery's power-off under way is carried too.
    let said = state(
        &policy,
        &[Degraded::Lap, Degraded::Heat],
        &[],
        true,
        true,
        &Gauged::UNKNOWN,
    );
    let example: atomos_json::Value = atomos_json::from_slice(include_bytes!(
        "../../atomos-power-interface/data/examples/state.json"
    ))
    .expect("the example reads");
    assert_eq!(said.value(), example);
    let atomos_json::Value::Object(fields) = example else {
        panic!("an object");
    };
    assert_eq!(State::of(&fields), Ok(said));
}

/// Verifies: R21.4 -- the time left and the charge limit carried as
/// values. Technique: example of each field set and of each absent.
/// Oracle: the interface's description, `Battery`'s fields.
#[test]
fn the_gauge_s_limit_and_times_are_carried_in_seconds_and_only_where_known() {
    let battery = |charging| {
        Policy::new(
            Profile::Balanced,
            Vec::new(),
            Supply {
                mains: charging,
                outside: charging,
                battery: Some(Battery {
                    percent: Some(80),
                    charging,
                }),
            },
        )
    };
    let wired = |policy: &Policy, gauged: &Gauged| {
        state(policy, &[], &[], false, false, gauged).value()["battery"].clone()
    };
    assert_eq!(
        wired(
            &battery(false),
            &Gauged {
                limit: None,
                held: false,
                to_empty: Some(Duration::from_millis(10_440_900)),
                to_full: None,
            }
        ),
        json!({"percent": 80, "charging": false, "held": false, "toEmpty": 10_440})
    );
    assert_eq!(
        wired(
            &battery(true),
            &Gauged {
                limit: Some(80),
                held: false,
                to_empty: None,
                to_full: Some(Duration::from_mins(48)),
            }
        ),
        json!({"percent": 80, "charging": true, "held": false, "limit": 80, "toFull": 2_880})
    );
    assert_eq!(
        wired(
            &battery(false),
            &Gauged {
                limit: Some(80),
                held: true,
                to_empty: None,
                to_full: None,
            }
        ),
        json!({"percent": 80, "charging": false, "held": true, "limit": 80})
    );
    // A machine without a battery carries none, whatever a gauge says.
    let mains = Policy::new(Profile::Balanced, Vec::new(), Supply::MAINS);
    assert_eq!(wired(&mains, &Gauged::UNKNOWN), atomos_json::Value::Null);
    let description = DEFINITION.description();
    for field in ["held: bool", "limit: ?int", "toEmpty: ?int", "toFull: ?int"] {
        assert!(description.contains(field), "{field}");
    }
}
