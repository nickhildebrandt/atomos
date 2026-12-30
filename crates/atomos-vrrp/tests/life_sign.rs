// SPDX-License-Identifier: Apache-2.0

//! The interval both members of a pair tell their standing every, and the
//! priority each says: RFC 9568's ranges.

use atomos_vrrp::life_sign::{Interval, Priority};
use proptest::prelude::*;

/// Verifies: REQ-NET-858. Technique: boundary. Oracle: specification (RFC
/// 9568 section 5.2.7: 1 to 4095 centiseconds, nought none).
#[test]
fn an_interval_is_one_to_4095_centiseconds() {
    assert_eq!(Interval::new(0), None);
    assert_eq!(Interval::new(1).map(Interval::centiseconds), Some(1));
    assert_eq!(Interval::new(4_095), Some(Interval::LONGEST));
    assert_eq!(Interval::new(4_096), None);
    assert_eq!(Interval::new(100), Some(Interval::SECOND));
}

/// Verifies: REQ-NET-858. Technique: boundary. Oracle: specification (a
/// centisecond is ten milliseconds; RFC 9568 section 6.1's default is a
/// second).
#[test]
fn an_interval_is_its_centiseconds_as_a_duration() {
    assert_eq!(Interval::SECOND.duration().as_millis(), 1_000);
    assert_eq!(Interval::LONGEST.duration().as_millis(), 40_950);
    assert_eq!(Interval::LONGEST.to_string(), "40.95 s");
    assert_eq!(
        Interval::new(5).map(|interval| interval.to_string()),
        Some("0.05 s".to_owned())
    );
}

/// Verifies: REQ-NET-855. Technique: boundary. Oracle: specification
/// (RFC 9568 section 5.2.4: nought is a leaving router's and 255 the
/// owner's, neither a priority a pair's member says).
#[test]
fn a_priority_is_one_to_254() {
    assert_eq!(Priority::new(0), None);
    assert_eq!(Priority::new(1), Some(Priority::INELIGIBLE));
    assert_eq!(Priority::new(254).map(Priority::get), Some(254));
    assert_eq!(Priority::new(255), None);
    assert_eq!(Priority::INELIGIBLE.to_string(), "1");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NET-858. Technique: property. Oracle: invariant (an
    /// interval made of its centiseconds is itself, and lasts ten
    /// milliseconds a centisecond).
    #[test]
    fn an_interval_is_made_again_of_its_centiseconds(centiseconds in 1u16..=4_095) {
        let interval = Interval::new(centiseconds).expect("within the range");
        prop_assert_eq!(Interval::new(interval.centiseconds()), Some(interval));
        prop_assert_eq!(
            interval.duration().as_millis(),
            u128::from(centiseconds) * 10
        );
    }
}
