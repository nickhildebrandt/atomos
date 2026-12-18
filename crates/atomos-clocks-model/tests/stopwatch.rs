// SPDX-License-Identifier: GPL-3.0-or-later

//! The stopwatch over the time since boot (F7) and its laps (F20, F21):
//! for any run of starts, stops and laps, the laps add up to the time
//! counted at the last of them, each keeps its difference to the one
//! before, and the text of a lap is cut to the tenth, never rounded.

mod common;

use std::cmp::Ordering;

use atomos_clocks_model::stopwatch::{State, Stopwatch, face, lap_text};
use proptest::prelude::*;

use common::moments::boot;

#[test]
fn a_lap_of_0_3_seconds_is_written_as_3_tenths() {
    // F21: upstream wrote (int)(0.3 * 10) as 2.
    let mut stopwatch = Stopwatch::new();
    stopwatch.start(boot(0));
    let lap = stopwatch.lap(boot(300));
    assert_eq!(
        lap.map(|lap| lap_text(lap.duration)).as_deref(),
        Some("00\u{200e} \u{2236} 00\u{200e} \u{2236} 00. 3")
    );
    assert_eq!(face(boot(59_990)).tenths, 9);
}

proptest! {
    #[test]
    fn laps_add_up_to_the_time_at_the_last(
        steps in proptest::collection::vec((0_u64..100_000, 0_u8..4), 1..60),
    ) {
        let mut stopwatch = Stopwatch::new();
        let mut now = 0;
        let mut last_lap = None;
        for (forward, act) in steps {
            now += forward;
            match act {
                0 => stopwatch.start(boot(now)),
                1 => stopwatch.stop(boot(now)),
                _ => {
                    if stopwatch.lap(boot(now)).is_some() {
                        last_lap = Some(stopwatch.elapsed(boot(now)));
                    }
                }
            }
        }
        let laps = stopwatch.laps();
        let total = laps.iter().map(|lap| lap.duration).sum();
        prop_assert_eq!(last_lap.unwrap_or_default(), total);
        for (index, pair) in laps.windows(2).enumerate() {
            let (ordering, by) = pair[1].delta.unwrap_or((Ordering::Equal, boot(0)));
            prop_assert_eq!(ordering, pair[1].duration.cmp(&pair[0].duration));
            prop_assert_eq!(by, pair[1].duration.abs_diff(pair[0].duration));
            prop_assert_eq!(pair[1].index, u32::try_from(index + 2).unwrap_or_default());
        }
        prop_assert!(laps.first().is_none_or(|lap| lap.delta.is_none()));
        if stopwatch.state() != State::Running {
            prop_assert_eq!(stopwatch.elapsed(boot(now)), stopwatch.elapsed(boot(now + 1_000)));
        }
    }

    #[test]
    fn a_lap_s_text_is_cut_to_the_tenth(milliseconds: u64) {
        let text = lap_text(boot(milliseconds));
        let tenth = (milliseconds % 1_000) / 100;
        let ending = format!(". {tenth}");
        prop_assert!(text.ends_with(&ending));
    }
}
