// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `serde_json`: `tests/lexical/float.rs`; changed for atomos, its
//! tests named for what they hold and its 1e-250 case corrected.
//!
//! The extended-precision float: normalised, rounded to an f32 or an f64,
//! made from one and turned into one, and multiplied.

use crate::lexical::float::ExtendedFloat;
use crate::lexical::rounding::round_nearest_tie_even;

/// Asserts that `(mant, exp)` normalises by `shift` bits to `(r_mant,
/// r_exp)`.
fn assert_normalises(mant: u64, exp: i32, shift: u32, r_mant: u64, r_exp: i32) {
    let mut x = ExtendedFloat { mant, exp };
    assert_eq!(x.normalise(), shift, "{mant} {exp}");
    assert_eq!(
        x,
        ExtendedFloat {
            mant: r_mant,
            exp: r_exp
        }
    );
}

/// Normalizing shifts the mantissa until its top bit is set and takes the
/// shift from the exponent, for an f32's and an f64's boundary values.
#[test]
fn normalising_shifts_the_mantissa_up_to_its_top_bit() {
    // f32: 0, the least value, 1e-40, 1e-20, 1, 1e20, the greatest value.
    assert_normalises(0, 0, 0, 0, 0);
    assert_normalises(1, -149, 63, 9223372036854775808, -212);
    assert_normalises(71362, -149, 47, 10043308644012916736, -196);
    assert_normalises(12379400, -90, 40, 13611294244890214400, -130);
    assert_normalises(8388608, -23, 40, 9223372036854775808, -63);
    assert_normalises(11368684, 43, 40, 12500000250510966784, 3);
    assert_normalises(16777213, 104, 40, 18446740775174668288, 64);

    // f64: the least value, 1e-250, 1e-150, 1e-45, 1e-40, 1e-20, 1, 1e20,
    // 1e40, 1e150, 1e250, the greatest value.
    assert_normalises(1, -1074, 63, 9223372036854775808, -1137);
    assert_normalises(6448907850777164, -883, 11, 13207363278391631872, -894);
    assert_normalises(7371020360979573, -551, 11, 15095849699286165504, -562);
    assert_normalises(6427752177035961, -202, 11, 13164036458569648128, -213);
    assert_normalises(4903985730770844, -185, 11, 10043362776618688512, -196);
    assert_normalises(6646139978924579, -119, 11, 13611294676837537792, -130);
    assert_normalises(4503599627370496, -52, 11, 9223372036854775808, -63);
    assert_normalises(6103515625000000, 14, 11, 12500000000000000000, 3);
    assert_normalises(8271806125530277, 80, 11, 16940658945086007296, 69);
    assert_normalises(5503284107318959, 446, 11, 11270725851789228032, 435);
    assert_normalises(6290184345309700, 778, 11, 12882297539194265600, 767);
    assert_normalises(9007199254740991, 971, 11, 18446744073709549568, 960);
}

/// Rounding to an f32 gives each pair its f32's mantissa and exponent,
/// the least value's from below it and the greatest's from above it.
#[test]
fn rounding_to_f32_gives_its_mantissa_and_exponent() {
    let cases: [(u64, i32, u64, i32); 8] = [
        // Underflow.
        (9223372036854775808, -213, 0, -149),
        // The least value.
        (9223372036854775808, -212, 1, -149),
        // 1e-40.
        (10043308644012916736, -196, 71362, -149),
        // 1e-20.
        (13611294244890214400, -130, 12379400, -90),
        // 1.
        (9223372036854775808, -63, 8388608, -23),
        // 1e20.
        (12500000250510966784, 3, 11368684, 43),
        // The greatest value.
        (18446740775174668288, 64, 16777213, 104),
        // Overflow.
        (18446740775174668288, 65, 16777213, 105),
    ];
    for (mant, exp, r_mant, r_exp) in cases {
        let mut x = ExtendedFloat { mant, exp };
        x.round_to_native::<f32, _>(round_nearest_tie_even);
        assert_eq!(
            x,
            ExtendedFloat {
                mant: r_mant,
                exp: r_exp
            }
        );
    }
}

/// Rounding to an f64 gives each pair its f64's mantissa and exponent,
/// 1.2345e-308's subnormal among them.
#[test]
fn rounding_to_f64_gives_its_mantissa_and_exponent() {
    let cases: [(u64, i32, u64, i32); 14] = [
        // Underflow.
        (9223372036854775808, -1138, 0, -1074),
        // The least value.
        (9223372036854775808, -1137, 1, -1074),
        // 1e-250 (upstream repeats 1e-150's case here; this is 1e-250's,
        // the pair normalising gives above).
        (13207363278391631872, -894, 6448907850777164, -883),
        // 1e-150.
        (15095849699286165504, -562, 7371020360979573, -551),
        // 1e-45.
        (13164036458569648128, -213, 6427752177035961, -202),
        // 1e-40.
        (10043362776618688512, -196, 4903985730770844, -185),
        // 1e-20.
        (13611294676837537792, -130, 6646139978924579, -119),
        // 1.
        (9223372036854775808, -63, 4503599627370496, -52),
        // 1e20.
        (12500000000000000000, 3, 6103515625000000, 14),
        // 1e40.
        (16940658945086007296, 69, 8271806125530277, 80),
        // 1e150.
        (11270725851789228032, 435, 5503284107318959, 446),
        // 1e250.
        (12882297539194265600, 767, 6290184345309700, 778),
        // The greatest value.
        (18446744073709549568, 960, 9007199254740991, 971),
        // A defect fixed upstream: 1.2345e-308.
        (10234494226754558294, -1086, 2498655817078750, -1074),
    ];
    for (mant, exp, r_mant, r_exp) in cases {
        let mut x = ExtendedFloat { mant, exp };
        x.round_to_native::<f64, _>(round_nearest_tie_even);
        assert_eq!(
            x,
            ExtendedFloat {
                mant: r_mant,
                exp: r_exp
            }
        );
    }
}

/// An f32 and the f64 it widens to make the same extended float, once
/// both are normalised.
#[test]
fn an_f32_and_its_f64_widening_make_the_same_extended_float() {
    let values: [f32; 26] = [
        1e-40, 2e-40, 1e-35, 2e-35, 1e-30, 2e-30, 1e-25, 2e-25, 1e-20, 2e-20, 1e-15, 2e-15, 1e-10,
        2e-10, 1e-5, 2e-5, 1.0, 2.0, 1e5, 2e5, 1e10, 2e10, 1e15, 2e15, 1e20, 2e20,
    ];
    for value in values {
        let mut narrow = ExtendedFloat::from_float(value);
        let mut wide = ExtendedFloat::from_float(f64::from(value));
        narrow.normalise();
        wide.normalise();
        assert_eq!(narrow, wide, "{value}");
    }
}

/// A sample of integers at the edges of their bit patterns, each with its
/// hexadecimal form.
const INTEGERS: [u64; 32] = [
    0,                    // 0x0
    1,                    // 0x1
    7,                    // 0x7
    15,                   // 0xF
    112,                  // 0x70
    119,                  // 0x77
    127,                  // 0x7F
    240,                  // 0xF0
    247,                  // 0xF7
    255,                  // 0xFF
    2032,                 // 0x7F0
    2039,                 // 0x7F7
    2047,                 // 0x7FF
    4080,                 // 0xFF0
    4087,                 // 0xFF7
    4095,                 // 0xFFF
    65520,                // 0xFFF0
    65527,                // 0xFFF7
    65535,                // 0xFFFF
    1048560,              // 0xFFFF0
    1048567,              // 0xFFFF7
    1048575,              // 0xFFFFF
    16777200,             // 0xFFFFF0
    16777207,             // 0xFFFFF7
    16777215,             // 0xFFFFFF
    268435440,            // 0xFFFFFF0
    268435447,            // 0xFFFFFF7
    268435455,            // 0xFFFFFFF
    4294967280,           // 0xFFFFFFF0
    4294967287,           // 0xFFFFFFF7
    4294967295,           // 0xFFFFFFFF
    18446744073709551615, // 0xFFFFFFFFFFFFFFFF
];

/// An extended float turns into the nearest f32: nought below the least
/// value, infinity above the greatest, and each sampled integer as the
/// language's conversion rounds it.
#[test]
fn an_extended_float_turns_into_the_nearest_f32() {
    let cases: [(u64, i32, f32); 11] = [
        // Underflow.
        (9223372036854775808, -213, 0.0),
        // The least value.
        (9223372036854775808, -212, 1e-45),
        (10043308644012916736, -196, 1e-40),
        (13611294244890214400, -130, 1e-20),
        (9223372036854775808, -63, 1.0),
        (12500000250510966784, 3, 1e20),
        // The greatest value.
        (18446740775174668288, 64, 3.402823e38),
        // Almost the greatest, at a high exponent.
        (1048575, 108, 3.4028204e38),
        // The greatest value and one more, twice.
        (16777216, 104, f32::INFINITY),
        (1048576, 108, f32::INFINITY),
        // 1e40.
        (16940658945086007296, 69, f32::INFINITY),
    ];
    for (mant, exp, expected) in cases {
        assert_eq!(
            ExtendedFloat { mant, exp }.into_float::<f32>(),
            expected,
            "{mant} {exp}"
        );
    }
    for int in INTEGERS {
        let fp = ExtendedFloat { mant: int, exp: 0 };
        assert_eq!(fp.into_float::<f32>(), int as f32, "{int} as f32");
    }
}

/// An extended float turns into the nearest f64: nought below the least
/// value, infinity above the greatest, the cases strtod failed on, and
/// each sampled integer as the language's conversion rounds it.
#[test]
fn an_extended_float_turns_into_the_nearest_f64() {
    let cases: [(u64, i32, f64); 18] = [
        // Underflow.
        (9223372036854775808, -1138, 0.0),
        // The least value.
        (9223372036854775808, -1137, 5e-324),
        (13207363278391631872, -894, 1e-250),
        (15095849699286165504, -562, 1e-150),
        (13164036458569648128, -213, 1e-45),
        (10043362776618688512, -196, 1e-40),
        (13611294676837537792, -130, 1e-20),
        (9223372036854775808, -63, 1.0),
        (12500000000000000000, 3, 1e20),
        (16940658945086007296, 69, 1e40),
        (11270725851789228032, 435, 1e150),
        (12882297539194265600, 767, 1e250),
        // The greatest value, twice.
        (9007199254740991, 971, 1.7976931348623157e308),
        (18446744073709549568, 960, 1.7976931348623157e308),
        // Overflow, twice.
        (9007199254740992, 971, f64::INFINITY),
        (18446744073709549568, 961, f64::INFINITY),
        // Underflow, adapted from failures in strtod.
        (18446744073709550712, -1139, 0.0),
        (18446744073709551460, -1139, 0.0),
    ];
    for (mant, exp, expected) in cases {
        assert_eq!(
            ExtendedFloat { mant, exp }.into_float::<f64>(),
            expected,
            "{mant} {exp}"
        );
    }
    let least = ExtendedFloat {
        exp: -1138,
        mant: 9223372036854776103,
    };
    assert_eq!(least.into_float::<f64>(), 5e-324);
    for int in INTEGERS {
        let fp = ExtendedFloat { mant: int, exp: 0 };
        assert_eq!(fp.into_float::<f64>(), int as f64, "{int} as f64");
    }
}

/// The pairs multiplied: two normalised values, ten by ten normalised,
/// and two values whose high bits alone are set.
fn products() -> [(ExtendedFloat, ExtendedFloat); 3] {
    let mut ten = ExtendedFloat { mant: 10, exp: 0 };
    ten.normalise();
    [
        (ten, ten),
        (
            ExtendedFloat {
                mant: 1 << 32,
                exp: -31,
            },
            ExtendedFloat {
                mant: 1 << 32,
                exp: -31,
            },
        ),
        (
            ExtendedFloat {
                mant: 10 << 31,
                exp: -31,
            },
            ExtendedFloat {
                mant: 10 << 31,
                exp: -31,
            },
        ),
    ]
}

/// Normalized 1e-45 and the normalised two, and their product, unnormalised.
const NORMALIZED: [ExtendedFloat; 3] = [
    ExtendedFloat {
        mant: 13164036458569648128,
        exp: -213,
    },
    ExtendedFloat {
        mant: 9223372036854775808,
        exp: -62,
    },
    ExtendedFloat {
        mant: 6582018229284824064,
        exp: -211,
    },
];

/// Multiplying two extended floats gives their product: of normalised
/// values unnormalised, and of integers the integer product.
#[test]
fn multiplying_extended_floats_gives_their_product() {
    let [a, b, c] = NORMALIZED;
    assert_eq!(a.mul(&b), c);

    let expected = [100.0, 4.0, 100.0];
    for ((a, b), expected) in products().into_iter().zip(expected) {
        assert_eq!(a.mul(&b).into_float::<f64>(), expected);
    }
}

/// Multiplying in place gives the same product as multiplying.
#[test]
fn multiplying_in_place_gives_the_same_product() {
    let [mut a, b, c] = NORMALIZED;
    a.imul(&b);
    assert_eq!(a, c);

    let expected = [100.0, 4.0, 100.0];
    for ((mut a, b), expected) in products().into_iter().zip(expected) {
        a.imul(&b);
        assert_eq!(a.into_float::<f64>(), expected);
    }
}
