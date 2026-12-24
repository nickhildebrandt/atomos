// SPDX-License-Identifier: GPL-3.0-or-later

//! The countdown before the shutter's command: the owner's three lengths,
//! their nicks, and the whole seconds the window shows as it runs.

use std::time::Duration;

use atomos_camera_model::countdown::{Countdown, remaining};
use proptest::prelude::*;

#[test]
fn the_countdowns_are_off_three_and_ten_seconds() {
    assert_eq!(Countdown::ALL.map(Countdown::seconds), [0, 3, 10]);
    assert_eq!(
        Countdown::ALL.map(Countdown::duration),
        [0, 3, 10].map(Duration::from_secs)
    );
    assert_eq!(Countdown::default(), Countdown::Off);
}

#[test]
fn a_countdown_is_read_from_its_nick_and_any_other_is_off() {
    assert_eq!(
        Countdown::ALL.map(Countdown::word),
        ["off", "three-seconds", "ten-seconds"]
    );
    for countdown in Countdown::ALL {
        assert_eq!(Countdown::of(countdown.word()), countdown);
    }
    // Upstream's five seconds is not offered.
    assert_eq!(Countdown::of("five-seconds"), Countdown::Off);
    assert_eq!(Countdown::of("5"), Countdown::Off);
}

#[test]
fn a_countdown_shows_each_whole_second_still_to_go() {
    let at = |milliseconds| remaining(Countdown::Three, Duration::from_millis(milliseconds));
    assert_eq!(
        [0, 1, 999, 1000, 1001, 2000, 2999, 3000, 9000].map(at),
        [3, 3, 3, 2, 2, 1, 1, 0, 0]
    );
    assert_eq!(remaining(Countdown::Ten, Duration::ZERO), 10);
    assert_eq!(remaining(Countdown::Off, Duration::ZERO), 0);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn what_is_shown_never_rises_and_ends_at_zero(
        countdown in prop::sample::select(Countdown::ALL.to_vec()),
        first in 0_u64..20_000,
        later in 0_u64..20_000,
    ) {
        let (earlier, after) = (first.min(later), first.max(later));
        let shown = |milliseconds| remaining(countdown, Duration::from_millis(milliseconds));
        prop_assert!(shown(after) <= shown(earlier));
        prop_assert!(shown(earlier) <= countdown.seconds());
        prop_assert_eq!(shown(countdown.seconds() * 1000), 0);
    }
}
