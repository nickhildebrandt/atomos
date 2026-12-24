// SPDX-License-Identifier: GPL-3.0-or-later

//! Where a seek lands: within the recording, both ways, for any position.

use atomos_sound_recorder_model::clock::SECOND;
use atomos_sound_recorder_model::playback::{Direction, NUDGE, STEP, sought};
use proptest::prelude::*;

#[test]
fn a_seek_moves_by_its_step_and_stops_at_either_end() {
    let duration = 60 * SECOND;
    assert_eq!(
        sought(30 * SECOND, duration, Direction::Backward, STEP),
        20 * SECOND
    );
    assert_eq!(
        sought(30 * SECOND, duration, Direction::Forward, STEP),
        40 * SECOND
    );
    // Upstream's seek back did nothing at all.
    assert_eq!(sought(5 * SECOND, duration, Direction::Backward, STEP), 0);
    // Upstream jumped to the start here.
    assert_eq!(
        sought(55 * SECOND, duration, Direction::Forward, STEP),
        duration
    );
    assert_eq!(
        sought(u64::MAX, u64::MAX, Direction::Forward, STEP),
        u64::MAX
    );
    assert_eq!(sought(0, duration, Direction::Forward, NUDGE), 5 * SECOND);
}

#[test]
fn a_duration_not_yet_known_bounds_no_seek_forward() {
    // Upstream, and a clamp to 0, would jump to the start.
    assert_eq!(
        sought(30 * SECOND, 0, Direction::Forward, STEP),
        40 * SECOND
    );
    assert_eq!(
        sought(30 * SECOND, 0, Direction::Backward, STEP),
        20 * SECOND
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_seek_lands_inside_the_recording(
        position in any::<u64>(),
        duration in 1..=u64::MAX,
        forward in any::<bool>(),
        step in any::<u64>(),
    ) {
        let direction = if forward { Direction::Forward } else { Direction::Backward };
        let landed = sought(position.min(duration), duration, direction, step);
        prop_assert!(landed <= duration);
        if forward {
            prop_assert!(landed >= position.min(duration));
        } else {
            prop_assert!(landed <= position.min(duration));
        }
    }
}
