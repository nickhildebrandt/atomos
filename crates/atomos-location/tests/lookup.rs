// SPDX-License-Identifier: Apache-2.0

//! A service's answer, whatever it is: read or refused, never a panic, and
//! a position read is always a place on the Earth.

use atomos_location::lookup::{Answer, read};
use proptest::prelude::{prop_assert, proptest};

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_bytes_are_an_answer_or_refused(body in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
        let _ = read(&body);
    }

    #[test]
    fn any_numbers_read_are_a_place_or_refused(
        latitude in proptest::num::f64::ANY,
        longitude in proptest::num::f64::ANY,
        accuracy in proptest::num::f64::ANY,
    ) {
        let body = format!(
            r#"{{"location":{{"lat":{latitude:e},"lng":{longitude:e}}},"accuracy":{accuracy:e}}}"#
        );
        if let Ok(Answer::Found { position, .. }) = read(body.as_bytes()) {
            prop_assert!((-90.0..=90.0).contains(&position.latitude()));
            prop_assert!((-180.0..=180.0).contains(&position.longitude()));
            prop_assert!(position.radius() > 0.0);
        }
    }
}
