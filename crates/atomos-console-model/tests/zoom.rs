// SPDX-License-Identifier: GPL-3.0-or-later

//! The zoom: from half to four times the font's size, in tenths.

use atomos_console_model::zoom::{MAX, MIN, NORMAL, Scale};
use proptest::prelude::*;

#[test]
fn the_normal_scale_is_the_font_s_size() {
    assert_eq!(Scale::default().factor(), 1.0);
    assert_eq!(Scale::default().percent(), 100);
    assert_eq!((MIN, NORMAL, MAX), (5, 10, 40));
}

#[test]
fn ten_steps_in_and_ten_out_are_the_normal_scale_again() {
    // Upstream's double drifted to 0.9999999999999999 (F3).
    let mut scale = Scale::default();
    for _ in 0..10 {
        scale = scale.larger().expect("larger");
    }
    assert_eq!(scale.percent(), 200);
    for _ in 0..10 {
        scale = scale.smaller().expect("smaller");
    }
    assert_eq!(scale, Scale::default());
}

#[test]
fn the_scale_stops_at_its_bounds() {
    assert_eq!(Scale::of(4.0).larger(), None);
    assert_eq!(Scale::of(0.5).smaller(), None);
    assert_eq!(Scale::of(9.0), Scale::of(4.0));
    assert_eq!(Scale::of(0.0), Scale::of(0.5));
    assert_eq!(Scale::of(-3.0).percent(), 50);
    assert_eq!(Scale::of(f64::NAN), Scale::default());
    assert_eq!(Scale::of(f64::INFINITY).percent(), 400);
}

#[test]
fn a_setting_is_read_into_the_nearest_tenth() {
    assert_eq!(Scale::of(0.999_999_999_999_999_9), Scale::default());
    assert_eq!(Scale::of(1.24).percent(), 120);
    assert_eq!(Scale::of(1.26).percent(), 130);
    assert!(Scale::of(1.5) > Scale::of(1.4));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// A scale read from any number is within the bounds and is read back
    /// from its own factor.
    #[test]
    fn any_number_is_a_scale_within_the_bounds(factor in any::<f64>()) {
        let scale = Scale::of(factor);
        prop_assert!((50..=400).contains(&scale.percent()));
        prop_assert_eq!(Scale::of(scale.factor()), scale);
    }
}
