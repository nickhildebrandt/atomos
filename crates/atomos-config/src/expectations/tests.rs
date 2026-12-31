// SPDX-License-Identifier: Apache-2.0

//! The checks of [`super`] as the test daemon answers them.

use super::Check;

#[test]
fn a_unit_is_active_by_the_one_check_of_a_running_unit_and_its_negation() {
    // Partition: a unit asked active, and asked not active -- each the
    // one check testd answers by the unit's whole state
    // (`docs/boot/testd.md`, `unit-active` and `unit-inactive`).
    assert_eq!(
        Check::unit_active("wiki.service"),
        Check::UnitActive {
            unit: "wiki.service".to_owned()
        }
    );
    assert_eq!(
        Check::unit_not_active("wiki.service"),
        Check::UnitInactive {
            unit: "wiki.service".to_owned()
        }
    );
}
