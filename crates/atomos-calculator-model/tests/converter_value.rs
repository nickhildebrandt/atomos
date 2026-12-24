// SPDX-License-Identifier: GPL-3.0-or-later

//! A converter's entry read as a value (GNOME Calculator 51.1's
//! `MathConverter`, `src/math-converter.vala`): what reads, and each way a
//! text does not read, said by its own failure.

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::number::{DEFAULT_PRECISION, Number};
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_calculator_model::text;
use atomos_calculator_model::units::value::{self, Notation};
use proptest::prelude::*;

/// The C locale's notation: `.` the radix, a space the separator.
const C: Notation = Notation {
    radix: '.',
    separator: ' ',
};

/// German: `,` the radix, `.` the separator.
const GERMAN: Notation = Notation {
    radix: ',',
    separator: '.',
};

/// A text read in decimal at the program's precision.
fn read(text: &str, notation: Notation) -> Result<Number, value::Error> {
    value::read(text, notation, 10, DEFAULT_PRECISION)
}

/// Whether a read gave `expected`.
fn reads_as(text: &str, notation: Notation, expected: &Number) -> bool {
    read(text, notation).is_ok_and(|number| number.equals(expected))
}

#[test]
fn a_number_in_the_person_s_notation_reads_with_its_groups_read_past() {
    // Requirement: the entry reads as the converter writes it. Technique:
    // partition by notation and by the separators the serialiser writes.
    // Oracle: the value written.
    assert!(reads_as(
        "1 234",
        C,
        &Number::integer(DEFAULT_PRECISION, 1234)
    ));
    assert!(reads_as(
        " 1.234,5 ",
        GERMAN,
        &Number::integer(DEFAULT_PRECISION, 12345).multiply(&Number::fraction(
            DEFAULT_PRECISION,
            1,
            10
        ))
    ));
    assert!(reads_as(
        "1\u{202f}0000",
        C,
        &Number::integer(DEFAULT_PRECISION, 10000)
    ));
    assert!(reads_as(
        "\u{2212}7",
        C,
        &Number::integer(DEFAULT_PRECISION, -7)
    ));
    assert!(
        value::read("ff", C, 16, DEFAULT_PRECISION)
            .is_ok_and(|number| number.equals(&Number::integer(DEFAULT_PRECISION, 255)))
    );
}

#[test]
fn pi_alone_signed_or_times_a_factor_reads() {
    // Requirement: the entry reads as the converter writes it, a multiple
    // of pi included. Technique: partition of the forms a multiple of pi
    // takes. Oracle: pi, its negation and its product with the factor.
    let pi = Number::pi(DEFAULT_PRECISION);
    assert!(reads_as("\u{3c0}", C, &pi));
    assert!(reads_as("-\u{3c0}", C, &pi.negate()));
    assert!(reads_as("\u{2212}\u{3c0}", C, &pi.negate()));
    assert!(reads_as(
        "2\u{3c0}",
        C,
        &pi.multiply(&Number::integer(DEFAULT_PRECISION, 2))
    ));
    assert_eq!(read("x\u{3c0}", C).err(), Some(value::Error::Malformed));
}

#[test]
fn each_way_a_text_does_not_read_is_its_own_failure_and_message() {
    // Requirement: a failure says what failed (archreview-r31 R31-10).
    // Technique: partition of the failures. Oracle: the messages the
    // engine lists, an empty entry saying nothing.
    assert_eq!(read("", C).err(), Some(value::Error::Empty));
    assert_eq!(read("  \u{202f} ", C).err(), Some(value::Error::Empty));
    assert_eq!(value::Error::Empty.text(), None);
    assert_eq!(read("1234x", C).err(), Some(value::Error::Malformed));
    assert_eq!(
        value::read("G", C, 16, DEFAULT_PRECISION).err(),
        Some(value::Error::Malformed)
    );
    assert_eq!(
        value::Error::Malformed.text().map(|said| said.to_string()),
        Some("The value to convert is not a number".to_owned())
    );
    assert_eq!(
        value::Error::TooLong.text().map(|said| said.to_string()),
        Some("The value to convert is too long".to_owned())
    );
    let messages = text::messages();
    assert!(messages.contains(&text::VALUE_NOT_A_NUMBER));
    assert!(messages.contains(&text::VALUE_TOO_LONG));
}

#[test]
fn a_value_is_bounded_as_an_expression_is() {
    // Requirement: every way in is bounded by the evaluation's
    // input_characters. Technique: boundary values, the bound and one past
    // it. Oracle: Limits::interactive().
    let bound = Limits::interactive().input_characters;
    assert!(read(&"1".repeat(bound), C).is_ok());
    assert_eq!(
        read(&"1".repeat(bound + 1), C).err(),
        Some(value::Error::TooLong)
    );
    assert_eq!(value::check_length(bound), Ok(()));
    assert_eq!(value::check_length(bound + 1), Err(value::Error::TooLong));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Requirement: what the converter writes, it reads back. Technique:
    /// metamorphic round trip over integers, bases and notations, the
    /// digits grouped. Oracle: the integer written.
    #[test]
    fn a_written_integer_reads_back(
        integer in any::<i64>(),
        base in prop::sample::select(vec![2_u32, 8, 10, 16]),
        german in any::<bool>(),
    ) {
        let notation = if german { GERMAN } else { C };
        let mut serialiser = Serialiser::new(Format::Fixed, base, 0);
        serialiser.radix = notation.radix;
        serialiser.separator = notation.separator;
        serialiser.show_separators = true;
        serialiser.leading_digits = 64;
        serialiser.limit_fixed = false;
        let number = Number::integer(DEFAULT_PRECISION, integer);
        let written = serialiser
            .write(&number, &mut Budget::new(Limits::interactive()))
            .expect("an integer is written");
        let read = value::read(&written, notation, base, DEFAULT_PRECISION);
        prop_assert!(read.as_ref().is_ok_and(|read| read.equals(&number)), "{written:?} read as {read:?}");
    }

    /// Requirement: any text ends in a value or in a failure, never in a
    /// panic, and only a blank one is empty. Technique: property over
    /// arbitrary text. Oracle: the partition of the failures.
    #[test]
    fn any_text_reads_or_fails_by_its_kind(text in "\\PC{0,40}") {
        match read(&text, C) {
            Err(value::Error::Empty) => prop_assert!(text.chars().all(char::is_whitespace)),
            Err(value::Error::TooLong) => prop_assert!(false, "40 characters are within the bound"),
            Ok(_) | Err(value::Error::Malformed) => prop_assert!(!text.trim().is_empty()),
        }
    }
}
