// SPDX-License-Identifier: Apache-2.0

//! The state the service says of `de.ts13.atomos.Power` (decision 0202),
//! made from its policy, held to the interface crate's example, which
//! every reader of the state is held to too: the service's side of the
//! one definition. The calls read and the state's form are
//! atomos-power-interface's own tests.

use atomos_power::interface::state;
use atomos_power::policy::Policy;
use atomos_power::supply::Supply;
use atomos_power_interface::profile::Profile;
use atomos_power_interface::state::{Battery, Degraded, State};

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
            battery: Some(Battery {
                percent: None,
                charging: false,
            }),
        },
    );
    // The empty battery's power-off under way is carried too.
    let said = state(&policy, &[Degraded::Lap, Degraded::Heat], &[], true, true);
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
