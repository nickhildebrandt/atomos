// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `serde_json`: `tests/lexical/algorithm.rs`; changed for atomos, its
//! tests named for what they hold.
//!
//! The fast path, exact where both the mantissa and the power of ten are,
//! and the moderate path, which says when its rounding is not certain.

use crate::lexical::algorithm::{fast_path, moderate_path};
use crate::lexical::num::Float;

/// The fast path takes every exponent within an f32's exact limits, one
/// past the mantissa's room only while the product stays exact, and no
/// exponent beyond the limits.
#[test]
fn the_fast_path_takes_exact_f32_values_and_refuses_the_rest() {
    let mantissa = (1 << f32::MANTISSA_SIZE) - 1;
    let (min_exp, max_exp) = f32::exponent_limit();
    for exp in min_exp..=max_exp {
        let f = fast_path::<f32>(mantissa, exp);
        assert!(f.is_some(), "should be valid {:?}.", (mantissa, exp));
    }

    // Slightly above the valid exponents: the mantissa takes the rest.
    assert_eq!(fast_path::<f32>(123, 15), Some(1.23e+17));

    // One more pushes the mantissa over.
    assert!(fast_path::<f32>(123, 16).is_none());

    // A mantissa too large: the checked multiplication overflows.
    assert!(fast_path::<f32>(mantissa, 11).is_none());

    assert!(
        fast_path::<f32>(mantissa, min_exp - 1).is_none(),
        "exponent under min_exp"
    );
    assert!(
        fast_path::<f32>(mantissa, max_exp + 1).is_none(),
        "exponent above max_exp"
    );
}

/// The fast path takes every exponent within an f64's exact limits and no
/// exponent beyond them, and gives the exact value it takes.
#[test]
fn the_fast_path_takes_exact_f64_values_and_refuses_the_rest() {
    let mantissa = (1 << f64::MANTISSA_SIZE) - 1;
    let (min_exp, max_exp) = f64::exponent_limit();
    for exp in min_exp..=max_exp {
        let f = fast_path::<f64>(mantissa, exp);
        assert!(f.is_some(), "should be valid {:?}.", (mantissa, exp));
    }

    assert!(
        fast_path::<f64>(mantissa, min_exp - 1).is_none(),
        "exponent under min_exp"
    );
    assert!(
        fast_path::<f64>(mantissa, max_exp + 1).is_none(),
        "exponent above max_exp"
    );

    assert_eq!(
        Some(0.04628372940652459),
        fast_path::<f64>(4628372940652459, -17)
    );
    assert_eq!(None, fast_path::<f64>(26383446160308229, -272));
}

/// The moderate path gives the correctly rounded value where its error
/// bound allows, and says it is not valid where it does not.
#[test]
fn the_moderate_path_rounds_correctly_or_says_it_cannot() {
    let cases: [(u64, i32, f64); 11] = [
        (1234567890, -1, 123456789.0),
        (1234567891, -1, 123456789.1),
        (12345678912, -2, 123456789.12),
        (123456789123, -3, 123456789.123),
        (1234567891234, -4, 123456789.1234),
        (12345678912345, -5, 123456789.12345),
        (123456789123456, -6, 123456789.123456),
        (1234567891234567, -7, 123456789.1234567),
        (12345678912345679, -8, 123456789.12345679),
        (4628372940652459, -17, 0.04628372940652459),
        (26383446160308229, -272, 2.6383446160308229e-256),
    ];
    for (mantissa, exponent, expected) in cases {
        let (f, valid) = moderate_path::<f64>(mantissa, exponent, false);
        assert!(valid, "{mantissa}e{exponent} should be valid");
        assert_eq!(f.into_float::<f64>(), expected, "{mantissa}e{exponent}");
    }

    let (_, valid) = moderate_path::<f64>(26383446160308230, -272, false);
    assert!(!valid, "should be invalid");
}
