// SPDX-License-Identifier: GPL-3.0-or-later

//! GNOME Calculator 51.1's tests/test-serializer.vala, row by row (the rows
//! in tests/fixtures/serialiser/rows.tsv, with the upstream line of each),
//! and the serialiser's other paths: trailing zeroes, complex values and
//! their residues, degrees-minutes-seconds, values held as bits, and the
//! bounds of the fixed format and of the budget.

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::error::Kind;
use atomos_calculator_model::number::{Number, literal};
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_multiprecision::{Complex, Float};
use proptest::prelude::*;

/// The rows of test-serializer.vala.
const SERIALISER_ROWS: &str = include_str!("fixtures/serialiser/rows.tsv");

/// The precision upstream's tests compute at.
const SERIALISER_PRECISION: u32 = 1000;

/// A budget without bounds.
fn unbounded() -> Budget {
    Budget::new(Limits::interactive())
}

/// A number as written in a base, at the tests' precision.
fn written_number(text: &str, base: u32) -> Number {
    literal::read(text, base, SERIALISER_PRECISION)
        .unwrap_or_else(|_| panic!("{text:?} is a number of base {base}"))
}

/// A serialiser of a format and base and nine trailing digits.
fn serialiser_of(format: Format, base: u32) -> Serialiser {
    let mut serialiser = Serialiser::new(format, base, 9);
    serialiser.limit_fixed = false;
    serialiser
}

/// A number written by a serialiser, or the error's text.
fn written(serialiser: &Serialiser, number: &Number) -> String {
    serialiser
        .write(number, &mut unbounded())
        .unwrap_or_else(|error| atomos_error::said(&error))
}

#[test]
fn every_row_of_upstream_test_serializer_comes_out_as_upstream_expects() {
    let mut failures = Vec::new();
    let mut count = 0;
    for line in SERIALISER_ROWS
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 6, "a row of six fields: {line}");
        let format = match fields[1] {
            "fixed" => Format::Fixed,
            "scientific" => Format::Scientific,
            "engineering" => Format::Engineering,
            _ => Format::Automatic,
        };
        let base = fields[3]
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let representation_base = fields[4]
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut serialiser = serialiser_of(format, base);
        serialiser.representation_base = representation_base;
        serialiser.show_separators = true;
        serialiser.separator = ',';
        let found = match literal::read(fields[2], base, SERIALISER_PRECISION) {
            Ok(number) => written(&serialiser, &number),
            Err(_) => "-".to_owned(),
        };
        count += 1;
        if found != fields[5] {
            failures.push(format!(
                "line {}: {:?} gave {found:?}, expected {:?}",
                fields[0], fields[2], fields[5]
            ));
        }
    }
    assert_eq!(
        count, 76,
        "the fixture holds every row of test-serializer.vala"
    );
    assert!(
        failures.is_empty(),
        "{} rows failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn trailing_zeroes_are_kept_where_they_are_shown() {
    let mut serialiser = serialiser_of(Format::Fixed, 10);
    serialiser.show_zeroes = true;
    assert_eq!(
        written(&serialiser, &written_number("1.5", 10)),
        "1.500000000"
    );
    assert_eq!(serialiser.zero(), "0.000000000");
    serialiser.trailing_digits = 0;
    assert_eq!(written(&serialiser, &written_number("2.5", 10)), "3");
    assert_eq!(serialiser.zero(), "0");
}

#[test]
fn a_fraction_that_ends_stops_the_digits_early() {
    let mut serialiser = serialiser_of(Format::Fixed, 2);
    serialiser.show_zeroes = true;
    let huge = Number::of_real(Float::power_of_two(64, 200));
    assert_eq!(
        written(&serialiser, &huge).len(),
        202,
        "two hundred and one digits and a radix"
    );
}

#[test]
fn complex_values_are_written_with_their_imaginary_unit() {
    let serialiser = serialiser_of(Format::Fixed, 10);
    let precision = SERIALISER_PRECISION;
    let cases = [
        (Number::gaussian(precision, 3, 4), "3+4i"),
        (Number::gaussian(precision, 3, -4), "3\u{2212}4i"),
        (Number::gaussian(precision, 0, 1), "i"),
        (Number::gaussian(precision, 0, -1), "\u{2212}i"),
        (Number::gaussian(precision, 2, 1), "2+i"),
        (Number::gaussian(precision, 2, -1), "2\u{2212}i"),
        (Number::gaussian(precision, 0, 2), "2i"),
    ];
    for (number, expected) in cases {
        assert_eq!(written(&serialiser, &number), expected);
    }
    let tiny = Number::complex(
        &Number::integer(precision, 0),
        &written_number("0.0000000000001", 10),
    );
    assert_eq!(
        written(&serialiser, &tiny),
        "0",
        "an imaginary part that rounds to zero leaves zero"
    );
    let tiny_beside = Number::complex(
        &Number::integer(precision, 2),
        &written_number("0.0000000000001", 10),
    );
    assert_eq!(written(&serialiser, &tiny_beside), "2");
}

#[test]
fn complex_values_are_written_in_the_exponential_formats() {
    let precision = SERIALISER_PRECISION;
    let scientific = serialiser_of(Format::Scientific, 10);
    let cases = [
        (Number::gaussian(precision, 3000, 4), "3\u{d7}10\u{b3}+4i"),
        (Number::gaussian(precision, 0, 4000), "4i\u{d7}10\u{b3}"),
        (Number::gaussian(precision, 0, 1), "i"),
        (Number::gaussian(precision, 5, 1), "5+i"),
        (Number::gaussian(precision, 5, -1), "5\u{2212}i"),
        (
            Number::gaussian(precision, 0, -20),
            "\u{2212}2i\u{d7}10\u{b9}",
        ),
    ];
    for (number, expected) in cases {
        assert_eq!(written(&scientific, &number), expected);
    }
    let automatic = serialiser_of(Format::Automatic, 10);
    let small = Number::complex(
        &written_number("0.0000000000001", 10),
        &Number::integer(precision, 1),
    );
    assert_eq!(
        written(&automatic, &small),
        "i",
        "the real part rounds away in the fixed format"
    );
    let tiny = written_number("0.0000000000001", 10);
    let both = Number::complex(&tiny, &tiny);
    assert_eq!(
        written(&automatic, &both),
        "1\u{d7}10\u{207b}\u{b9}\u{b3}+i\u{d7}10\u{207b}\u{b9}\u{b3}"
    );
}

#[test]
fn a_residue_of_rounding_beside_a_component_is_written_as_zero() {
    let precision = 200;
    let pi = Float::pi(precision);
    let half_turn =
        Complex::with_rounded_parts(precision, &Float::new(1), &pi).exponential(precision);
    let number = Number::of_complex(half_turn);
    for format in [
        Format::Automatic,
        Format::Fixed,
        Format::Scientific,
        Format::Engineering,
    ] {
        assert_eq!(
            written(&serialiser_of(format, 10), &number),
            "\u{2212}1",
            "{format:?}"
        );
    }
    let pi = Float::pi(precision).quotient(&Float::from(2), precision);
    let quarter_turn = Number::of_complex(
        Complex::with_rounded_parts(precision, &Float::new(1), &pi).exponential(precision),
    );
    assert_eq!(
        written(&serialiser_of(Format::Scientific, 10), &quarter_turn),
        "i"
    );
}

#[test]
fn values_held_as_bits_are_written_as_their_specials() {
    let serialiser = serialiser_of(Format::Automatic, 10);
    assert_eq!(
        written(&serialiser, &Number::double(64, f64::INFINITY)),
        "\u{221e}"
    );
    assert_eq!(
        written(&serialiser, &Number::double(64, f64::NEG_INFINITY)),
        "\u{2212}\u{221e}"
    );
    assert_eq!(written(&serialiser, &Number::double(64, f64::NAN)), "NaN");
}

#[test]
fn an_infinity_that_is_no_bit_pattern_is_an_overflow_in_every_format() {
    let infinity = Number::of_real(Float::from(f64::INFINITY).rounded(64));
    let not_a_number = Number::of_complex(Complex::with_rounded_parts(
        64,
        &Float::from(1),
        &Float::from(f64::NAN).rounded(64),
    ));
    for format in [
        Format::Automatic,
        Format::Fixed,
        Format::Scientific,
        Format::Engineering,
    ] {
        let serialiser = serialiser_of(format, 10);
        for number in [&infinity, &not_a_number] {
            assert_eq!(written(&serialiser, number), "Overflow error", "{format:?}");
        }
    }
}

#[test]
fn bases_outside_two_to_sixteen_are_brought_within_them() {
    let twelve = written_number("12", 10);
    let mut serialiser = serialiser_of(Format::Automatic, 0);
    assert_eq!(
        written(&serialiser, &twelve),
        "1100",
        "base 0 writes in base 2"
    );
    serialiser.base = 99;
    serialiser.representation_base = 99;
    assert_eq!(
        written(&serialiser, &twelve),
        "C",
        "base 99 writes in base 16"
    );
    serialiser.base = 1;
    serialiser.representation_base = 10;
    assert_eq!(written(&serialiser, &twelve), "12\u{2081}\u{2080}");
    let mut scientific = serialiser_of(Format::Scientific, 1);
    scientific.representation_base = 1;
    assert_eq!(written(&scientific, &twelve), "1100");
}

#[test]
fn the_fixed_format_refuses_a_value_beyond_its_bound() {
    let mut serialiser = Serialiser::new(Format::Fixed, 10, 9);
    let huge = Number::of_real(Float::power_of_two(64, 70));
    let error = serialiser
        .write(&huge, &mut unbounded())
        .err()
        .unwrap_or_else(|| panic!("2^70 exceeds 64 bits"));
    assert_eq!(error.kind, Kind::Mathematical);
    assert!(atomos_error::said(&error).starts_with("The result is too long"));
    serialiser.format = Format::Automatic;
    assert_eq!(
        written(&serialiser, &huge),
        "1.180591621\u{d7}10\u{b2}\u{b9}"
    );
}

#[test]
fn the_budget_bounds_the_digits_written() {
    let mut limits = Limits::interactive();
    limits.output_digits = 4;
    let serialiser = Serialiser::new(Format::Fixed, 10, 0);
    let error = serialiser
        .write(&Number::integer(64, 100_000), &mut Budget::new(limits))
        .err()
        .unwrap_or_else(|| panic!("six digits exceed four"));
    assert_eq!(error.kind, Kind::ResourceLimit);
    let huge = Number::of_real(Float::power_of_two(64, 100));
    let mut unbounded_fixed = Serialiser::new(Format::Fixed, 10, 0);
    unbounded_fixed.limit_fixed = false;
    let error = unbounded_fixed.write(&huge, &mut Budget::new(limits)).err();
    assert_eq!(
        error.map(|error| error.kind),
        Some(Kind::ResourceLimit),
        "refused before the digits are made"
    );
    assert_eq!(
        serialiser
            .write(&Number::integer(64, 1000), &mut Budget::new(limits))
            .ok()
            .as_deref(),
        Some("1000")
    );
}

#[test]
fn engineering_exponents_are_multiples_of_three() {
    let serialiser = serialiser_of(Format::Engineering, 10);
    assert_eq!(
        written(&serialiser, &written_number("12345", 10)),
        "12.345\u{d7}10\u{b3}"
    );
    assert_eq!(
        written(&serialiser, &written_number("0.00012345", 10)),
        "123.45\u{d7}10\u{207b}\u{2076}"
    );
    assert_eq!(
        written(&serialiser, &written_number("-999999.9999999", 10)),
        "\u{2212}1\u{d7}10\u{2076}"
    );
    let mut grouped = serialiser_of(Format::Engineering, 10);
    grouped.show_separators = true;
    grouped.separator = ',';
    assert_eq!(
        written(&grouped, &written_number("999999.9999999", 10)),
        "1\u{d7}10\u{2076}"
    );
}

#[test]
fn a_magnitude_just_below_a_power_takes_the_exponent_below_it() {
    let serialiser = serialiser_of(Format::Scientific, 10);
    let below = written_number("999.999999999999999999999999999999", 10);
    assert_eq!(
        written(&serialiser, &below),
        "1\u{d7}10\u{b3}",
        "the logarithm rounds up to 3, the mantissa at 10^2 rounds up to 10"
    );
    let exact = written_number("999.99", 10);
    assert_eq!(written(&serialiser, &exact), "9.9999\u{d7}10\u{b2}");
}

#[test]
fn exponents_are_written_in_the_base_with_superscript_letters() {
    let serialiser = serialiser_of(Format::Automatic, 16);
    let number = Number::of_real(Float::power_of_two(64, 4 * 0xAB));
    assert_eq!(written(&serialiser, &number), "1\u{d7}10\u{1d2c}\u{1d2e}");
    let number = Number::of_real(Float::power_of_two(64, 4 * 0xCDEF));
    assert_eq!(
        written(&serialiser, &number),
        "1\u{d7}10\u{1d9c}\u{1d30}\u{1d31}\u{1da0}"
    );
}

#[test]
fn groups_are_four_digits_apart_outside_decimal() {
    let mut serialiser = serialiser_of(Format::Fixed, 10);
    serialiser.separator = '.';
    serialiser.separator_count = 3;
    assert_eq!(serialiser.group_separator(), '.');
    assert_eq!(serialiser.group_size(), 3);
    serialiser.representation_base = 16;
    assert_eq!(serialiser.group_separator(), '\u{202f}');
    assert_eq!(serialiser.group_size(), 4);
    assert!(
        serialiser.is_separator('.')
            && serialiser.is_separator('\u{202f}')
            && !serialiser.is_separator(',')
    );
    serialiser.separator_count = 0;
    serialiser.representation_base = 10;
    serialiser.show_separators = true;
    assert_eq!(
        written(&serialiser, &Number::integer(64, 1_234_567)),
        "1234567",
        "groups of no digits are none"
    );
}

#[test]
fn degrees_minutes_and_seconds_carry_at_sixty() {
    let serialiser = serialiser_of(Format::Automatic, 10);
    let dms = |text: &str| {
        serialiser
            .write_dms(&written_number(text, 10), &mut unbounded())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    assert_eq!(dms("1.5"), "1\u{b0}30\u{2032}0\u{2033}");
    assert_eq!(dms("10.2625"), "10\u{b0}15\u{2032}45\u{2033}");
    assert_eq!(
        dms("1.99999999999999"),
        "2\u{b0}0\u{2032}0\u{2033}",
        "seconds and minutes carry into degrees"
    );
    assert_eq!(
        dms("1.4999999999999"),
        "1\u{b0}30\u{2032}0\u{2033}",
        "seconds carry into minutes"
    );
    let exact = Number::of_real(Float::from(30.5).rounded(SERIALISER_PRECISION));
    assert_eq!(
        serialiser
            .write_dms(&exact, &mut unbounded())
            .ok()
            .as_deref(),
        Some("30\u{b0}30\u{2032}0\u{2033}")
    );
    let coarse = Number::of_real(Float::from(2.5).rounded(4));
    let written = serialiser.write_dms(&coarse, &mut unbounded()).ok();
    assert_eq!(
        written.as_deref(),
        Some("3\u{b0}0\u{2032}0\u{2033}"),
        "four bits are no hair at all"
    );
    let complex = Number::gaussian(64, 1, 1);
    assert!(
        serialiser.write_dms(&complex, &mut unbounded()).is_err(),
        "a complex angle has no degrees"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn integers_read_back_from_their_fixed_digits(value in any::<i64>(), base in prop::sample::select(vec![2u32, 8, 10, 16])) {
        let serialiser = serialiser_of(Format::Fixed, base);
        let text = written(&serialiser, &Number::integer(SERIALISER_PRECISION, value)).replace('\u{2212}', "-");
        let read = literal::read(&text, base, SERIALISER_PRECISION).map(|number| number.to_integer());
        prop_assert_eq!(read.ok(), Some(value));
    }

    #[test]
    fn automatic_writing_never_fails_on_finite_reals(mantissa in any::<f64>().prop_filter("finite", |value| value.is_finite())) {
        let serialiser = Serialiser::new(Format::Automatic, 10, 9);
        let number = Number::of_real(Float::from(mantissa).rounded(SERIALISER_PRECISION));
        prop_assert!(serialiser.write(&number, &mut unbounded()).is_ok());
    }
}
