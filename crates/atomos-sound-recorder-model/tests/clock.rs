// SPDX-License-Identifier: GPL-3.0-or-later

//! The clock of a duration, the desktop's one running face in tenths
//! (roadmap M22.352), held at upstream's cases and at the hour's bound --
//! 59:59.9 and 1:00:00.0 --, with the locale's decimal mark, and cut, never
//! rounded, for any duration.

use atomos_sound_recorder_model::clock::{SECOND, markup};
use proptest::prelude::*;

#[test]
fn a_clock_is_the_running_face_with_its_tenth_small() {
    let cases = [
        (0, '.', "0\u{2236}00.<small>0</small>"),
        (523_000_000, '.', "0\u{2236}00.<small>5</small>"),
        (2_500_000_000, ',', "0\u{2236}02,<small>5</small>"),
        (
            59 * SECOND + 999_999_999,
            '.',
            "0\u{2236}59.<small>9</small>",
        ),
        (
            3_599 * SECOND + 900_000_000,
            '.',
            "59\u{2236}59.<small>9</small>",
        ),
        (
            3_600 * SECOND,
            '.',
            "1\u{2236}00\u{2236}00.<small>0</small>",
        ),
        (
            25 * 3_600 * SECOND,
            '.',
            "25\u{2236}00\u{2236}00.<small>0</small>",
        ),
    ];
    for (nanoseconds, radix, expected) in cases {
        assert_eq!(markup(nanoseconds, radix), expected, "{nanoseconds} ns");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_clock_s_tenth_is_cut(nanoseconds in any::<u64>()) {
        let tenth = nanoseconds / (SECOND / 10) % 10;
        let written = markup(nanoseconds, '.');
        let ending = format!(".<small>{tenth}</small>");
        prop_assert!(written.ends_with(&ending), "{written:?}");
    }
}
