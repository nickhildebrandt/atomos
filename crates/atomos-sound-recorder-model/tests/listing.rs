// SPDX-License-Identifier: GPL-3.0-or-later

//! The order of the list: a recording goes before the first that is not
//! newer, so the list stays newest first.

use atomos_sound_recorder_model::listing::place;
use proptest::prelude::*;

#[test]
fn a_recording_goes_before_the_first_not_newer() {
    assert_eq!(place([], 5), 0);
    assert_eq!(place([9, 7, 3], 8), 1);
    assert_eq!(
        place([9, 7, 3], 7),
        1,
        "before one of its own time, as upstream"
    );
    assert_eq!(place([9, 7, 3], 1), 3);
    assert_eq!(place([9, 7, 3], 10), 0);
}

proptest! {
    #[test]
    fn inserting_keeps_the_list_newest_first(times in proptest::collection::vec(any::<i64>(), 0..50)) {
        let mut list: Vec<i64> = Vec::new();
        for time in times {
            let at = place(list.iter().copied(), time);
            list.insert(usize::try_from(at).unwrap_or(usize::MAX), time);
            prop_assert!(list.windows(2).all(|pair| pair[0] >= pair[1]));
        }
    }
}
