// SPDX-License-Identifier: GPL-3.0-or-later

//! The forms a result is shown in and its marker: the owner's decision
//! Q-601 of 2026-12-20 -- an exact result switched between a decimal, an
//! improper fraction and a mixed number (`1.75`, `7/4`, `1 3/4`), and a
//! value marked "\u{2248}" where it is rounded. GNOME Calculator has
//! neither, and no test to port; each test names the requirement it
//! verifies, its technique and its oracle. The oracle of a decimal's value
//! is this file's own reading of its digits by rational arithmetic
//! ([`decimal_value`]), never the serialiser's.

mod common;

use std::convert::Infallible;
use std::ops::Range;

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::editor::Editor;
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Environment, Settings};
use atomos_calculator_model::form::{
    self, FRACTION_SLASH, Form, OVERLINE, PERIOD_BOUND, Shown, TERM_BOUND, WHOLE_SEPARATOR,
};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::{
    DEFAULT_PRECISION, EXACT_BITS, Number, RandomStream, literal,
};
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_calculator_model::session::Session;
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use atomos_multiprecision::{Float, Integer, Rational};
use proptest::prelude::*;

use common::{display_budget, exact};

/// The formats of the preferences' result format row (roadmap M12.53).
const FORMATS: [Format; 4] = [
    Format::Automatic,
    Format::Fixed,
    Format::Scientific,
    Format::Engineering,
];

/// The forms of an exact rational beyond one whose decimal digits end,
/// `7/4`: the three of the owner's decision, no recurring decimal.
const ENDING_BEYOND_ONE: [Form; 3] = [Form::Decimal, Form::ImproperFraction, Form::MixedNumber];

/// The superscript digits an exponent is written in, zero to nine.
const SUPERSCRIPTS: [char; 10] = [
    '\u{2070}', '\u{b9}', '\u{b2}', '\u{b3}', '\u{2074}', '\u{2075}', '\u{2076}', '\u{2077}',
    '\u{2078}', '\u{2079}',
];

/// A serialiser of a format, nine digits, the C locale's radix and no
/// grouping.
fn serialiser_in(format: Format) -> Serialiser {
    Serialiser::new(format, 10, 9)
}

/// A number shown by a serialiser in a form.
fn shown_in(serialiser: &Serialiser, number: &Number, form: Form) -> Shown {
    serialiser
        .show(number, form, &mut display_budget())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The value of an expression as the Calculator evaluates it.
fn value_of(expression: &str) -> Result<Number, String> {
    let variables = Variables::new();
    let functions = Functions::new();
    let units = Units::english();
    let environment = Environment {
        settings: Settings::default(),
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    equation::evaluate(expression, &environment, None, &mut display_budget())
        .map(|evaluation| evaluation.value)
        .map_err(|error| format!("{error:?}"))
}

/// The value a decimal stands for, read by rational arithmetic: a sign,
/// digits with the group separator between them, the radix and digits,
/// and `\u{d7}10` with a superscript exponent; nothing for other text.
fn decimal_value(text: &str, radix: char, separator: char) -> Option<Rational> {
    let (mantissa, exponent) = text.split_once("\u{d7}10").unwrap_or((text, ""));
    let (negative, mantissa) = match mantissa.strip_prefix('\u{2212}') {
        Some(rest) => (true, rest),
        None => (false, mantissa),
    };
    let mantissa: String = mantissa.chars().filter(|c| *c != separator).collect();
    let (whole, fraction) = mantissa.split_once(radix).unwrap_or((&mantissa, ""));
    if whole.is_empty() || !(whole.chars().chain(fraction.chars())).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let places = u32::try_from(fraction.len()).ok()?;
    let digits = Integer::read(&format!("{whole}{fraction}"), 10).ok()?;
    let mut value = Rational::fraction(digits, Integer::natural_power(10, places)?);
    let (smaller, exponent) = match exponent.strip_prefix('\u{207b}') {
        Some(rest) => (true, rest),
        None => (false, exponent),
    };
    let mut power: u32 = 0;
    for digit in exponent.chars() {
        let digit = SUPERSCRIPTS
            .iter()
            .position(|superscript| *superscript == digit)?;
        power = power * 10 + u32::try_from(digit).ok()?;
    }
    let scale = Rational::from(Integer::natural_power(10, power)?);
    value = if smaller {
        value / scale
    } else {
        value * scale
    };
    Some(if negative { -value } else { value })
}

/// The exact value a text reads back as, by the literal reader and by an
/// evaluation of the text as an expression, which must agree.
fn fraction_value(text: &str) -> Rational {
    let literal = literal::read(text, 10, DEFAULT_PRECISION)
        .unwrap_or_else(|_| panic!("{text:?} is no literal"));
    let evaluation = value_of(text).unwrap_or_else(|why| panic!("{text:?}: {why}"));
    assert_eq!(literal.exact(), evaluation.exact(), "{text:?}");
    literal
        .exact()
        .cloned()
        .unwrap_or_else(|| panic!("{text:?} reads back inexactly"))
}

/// A fraction of any size: an `i64` numerator and denominator, or one of
/// up to sixty digits each.
fn any_fraction() -> impl Strategy<Value = Rational> {
    prop_oneof![
        (any::<i64>(), 1..i64::MAX)
            .prop_map(|(numerator, denominator)| Rational::fraction(numerator, denominator)),
        ("-?[1-9][0-9]{0,59}", "[1-9][0-9]{0,59}").prop_map(|(numerator, denominator)| {
            let read = |text: &str| {
                Integer::read(text, 10).unwrap_or_else(|_| panic!("{text} is an integer"))
            };
            Rational::fraction(read(&numerator), read(&denominator))
        }),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: Q-601 (a fraction is exact). Technique: property, over
    /// every exact rational that is no integer. Oracle: rational
    /// arithmetic -- the improper and the mixed form read back, by the
    /// literal reader and as an expression, give the rational exactly, and
    /// write it as Unicode writes a fraction, the sign once in front.
    #[test]
    fn both_fractions_read_back_as_the_value_exactly(value in any_fraction()) {
        prop_assume!(*value.denominator() != 1);
        let number = Number::of_rational(DEFAULT_PRECISION, value.clone());
        let serialiser = serialiser_in(Format::Automatic);
        for form in [Form::ImproperFraction, Form::MixedNumber] {
            let fraction = shown_in(&serialiser, &number, form);
            prop_assert!(!fraction.approximate);
            prop_assert_eq!(fraction_value(&fraction.text), value.clone(), "{:?}", &fraction.text);
            let unsigned = fraction.text.strip_prefix('\u{2212}').unwrap_or(&fraction.text);
            prop_assert_eq!(fraction.text.len() != unsigned.len(), value < Rational::new());
            let written = |c: char| c.is_ascii_digit() || c == FRACTION_SLASH || c == WHOLE_SEPARATOR;
            prop_assert!(unsigned.chars().all(written), "{:?}", &fraction.text);
            prop_assert_eq!(unsigned.matches(FRACTION_SLASH).count(), 1);
        }
    }

    /// Verifies: Q-601 (marked where rounded). Technique: property, over
    /// every exact rational, every result format and accuracy, with and
    /// without grouping. Oracle: rational arithmetic -- the decimal carries
    /// the marker exactly when its digits, read back, differ from the
    /// value.
    #[test]
    fn a_decimal_is_marked_exactly_when_its_digits_are_not_the_value(
        value in prop_oneof![any_fraction(), any::<i64>().prop_map(Rational::from)],
        format in proptest::sample::select(FORMATS.to_vec()),
        accuracy in 0..16_usize,
        locale in proptest::sample::select(vec![('.', ',', false), ('.', ',', true), (',', '.', true)]),
    ) {
        let (radix, separator, grouped) = locale;
        let mut serialiser = Serialiser::new(format, 10, accuracy);
        serialiser.radix = radix;
        serialiser.separator = separator;
        serialiser.show_separators = grouped;
        serialiser.limit_fixed = false;
        let number = Number::of_rational(DEFAULT_PRECISION, value.clone());
        let decimal = shown_in(&serialiser, &number, Form::Decimal);
        prop_assert_eq!(decimal.form, Form::Decimal);
        let digits = decimal_value(&decimal.text, radix, separator)
            .unwrap_or_else(|| panic!("{:?} is no decimal", decimal.text));
        prop_assert_eq!(decimal.approximate, digits != value, "{:?}", &decimal.text);
    }

    /// Verifies: Q-601 (a value without its exact rational is marked).
    /// Technique: property, over every finite double and the binary
    /// fractions of a few places -- floats whose digits can be every digit
    /// of their value -- every result format and accuracy, with and
    /// without grouping. Oracle: Q-601 as the coordinator ruled it on
    /// 2026-12-25: a value that lost its exact rational is marked, as its
    /// float may be a rounding however short its digits.
    #[test]
    fn every_float_without_its_rational_is_marked(
        value in prop_oneof![
            any::<f64>().prop_filter("finite", |value| value.is_finite()),
            (any::<i32>(), 0..12_i32).prop_map(|(numerator, places)| {
                f64::from(numerator) / f64::from(2_i32.pow(places.unsigned_abs()))
            }),
        ],
        format in proptest::sample::select(FORMATS.to_vec()),
        accuracy in 0..16_usize,
        locale in proptest::sample::select(vec![('.', ',', false), ('.', ',', true), (',', '.', true)]),
    ) {
        let (radix, separator, grouped) = locale;
        let mut serialiser = Serialiser::new(format, 10, accuracy);
        serialiser.radix = radix;
        serialiser.separator = separator;
        serialiser.show_separators = grouped;
        serialiser.limit_fixed = false;
        let number = Number::double(DEFAULT_PRECISION, value);
        prop_assert!(number.exact().is_none());
        let decimal = shown_in(&serialiser, &number, Form::Decimal);
        prop_assert!(decimal.approximate, "{:?} of {}", &decimal.text, value);
    }

    /// Verifies: Q-601 (the three forms show one value). Technique:
    /// metamorphic, over every exact rational: the improper fraction and
    /// the mixed number are the same value, and the mixed number's whole
    /// part is the value truncated.
    #[test]
    fn the_mixed_number_is_the_whole_part_and_the_rest(value in any_fraction()) {
        prop_assume!(*value.denominator() != 1);
        let number = Number::of_rational(DEFAULT_PRECISION, value.clone());
        let serialiser = serialiser_in(Format::Automatic);
        let mixed = shown_in(&serialiser, &number, Form::MixedNumber).text;
        let improper = shown_in(&serialiser, &number, Form::ImproperFraction).text;
        let unsigned = mixed.trim_start_matches('\u{2212}');
        let whole = value.numerator().clone().absolute() / value.denominator().clone();
        if let Some((written, _)) = unsigned.split_once(WHOLE_SEPARATOR) {
            prop_assert_eq!(written, whole.to_string());
        } else {
            prop_assert!(whole.is_zero());
            prop_assert_eq!(&mixed, &improper);
        }
    }
}

/// Verifies: Q-601 (the toggle between the forms). Technique: boundary --
/// zero, integers, a proper fraction, an improper one, both signs. Oracle:
/// Q-601's example (1.75, 7/4, 1 3/4) and the definition of the forms: an
/// integer has no fraction to switch to, a proper fraction's mixed number is
/// its fraction.
#[test]
fn the_forms_offered_follow_the_value() {
    let serialiser = serialiser_in(Format::Automatic);
    let budget = display_budget();
    for integer in [0, 1, -1, 42, i64::MAX, i64::MIN] {
        let number = Number::integer(DEFAULT_PRECISION, integer);
        assert_eq!(
            serialiser.forms(&number, &budget),
            [Form::Decimal],
            "{integer}"
        );
        let decimal = shown_in(&serialiser, &number, Form::MixedNumber);
        assert_eq!(decimal.form, Form::Decimal, "{integer}");
    }
    let proper = exact(DEFAULT_PRECISION, -3, 4);
    assert_eq!(
        serialiser.forms(&proper, &budget),
        [Form::Decimal, Form::ImproperFraction]
    );
    let mixed = shown_in(&serialiser, &proper, Form::MixedNumber);
    assert_eq!(
        mixed,
        shown_in(&serialiser, &proper, Form::ImproperFraction)
    );
    assert_eq!(mixed.text, "\u{2212}3\u{2044}4");
    let improper = exact(DEFAULT_PRECISION, 7, 4);
    assert_eq!(serialiser.forms(&improper, &budget), ENDING_BEYOND_ONE);
    let texts: Vec<String> = ENDING_BEYOND_ONE
        .into_iter()
        .map(|form| shown_in(&serialiser, &improper, form).text)
        .collect();
    assert_eq!(texts, ["1.75", "7\u{2044}4", "1\u{2009}3\u{2044}4"]);
    let negative: Vec<String> = ENDING_BEYOND_ONE
        .into_iter()
        .map(|form| shown_in(&serialiser, &exact(DEFAULT_PRECISION, -7, 4), form).text)
        .collect();
    assert_eq!(
        negative,
        [
            "\u{2212}1.75",
            "\u{2212}7\u{2044}4",
            "\u{2212}1\u{2009}3\u{2044}4"
        ]
    );
}

/// Verifies: Q-601 (fractions where a decimal number is written).
/// Technique: partition, over the representation bases and a value
/// converted to another. Oracle: the module's documentation -- fractions in
/// decimal only, where no subscript base is written.
#[test]
fn fractions_are_offered_in_decimal_only() {
    let budget = display_budget();
    for base in [2, 8, 16] {
        let serialiser = serialiser_in(Format::Automatic);
        let converted = Serialiser {
            representation_base: base,
            ..serialiser.clone()
        };
        assert_eq!(
            converted.forms(&exact(DEFAULT_PRECISION, 7, 4), &budget),
            [Form::Decimal]
        );
        let programming = Serialiser::new(Format::Automatic, base, 9);
        assert_eq!(
            programming.forms(&exact(DEFAULT_PRECISION, 7, 4), &budget),
            [Form::Decimal]
        );
    }
}

/// Verifies: Q-601 (the forms in every result format, M12.53). Technique:
/// combinatorial, the four formats by the three forms. Oracle: the
/// definition -- a fraction is the same text in every format, never
/// marked; the decimal follows the format.
#[test]
fn every_format_writes_the_same_fractions() {
    let value = exact(DEFAULT_PRECISION, 1, 3);
    let fractions: Vec<(Shown, Shown)> = FORMATS
        .into_iter()
        .map(|format| {
            let serialiser = serialiser_in(format);
            (
                shown_in(&serialiser, &value, Form::ImproperFraction),
                shown_in(&serialiser, &value, Form::MixedNumber),
            )
        })
        .collect();
    for (improper, mixed) in &fractions {
        assert_eq!(improper.text, "1\u{2044}3");
        assert_eq!(mixed, improper);
        assert!(!improper.approximate);
    }
    let decimals: Vec<(String, bool)> = FORMATS
        .into_iter()
        .map(|format| {
            let decimal = shown_in(&serialiser_in(format), &value, Form::Decimal);
            (decimal.text, decimal.approximate)
        })
        .collect();
    assert_eq!(
        decimals,
        [
            ("0.333333333".to_owned(), true),
            ("0.333333333".to_owned(), true),
            ("3.333333333\u{d7}10\u{207b}\u{b9}".to_owned(), true),
            ("333.333333333\u{d7}10\u{207b}\u{b3}".to_owned(), true),
        ]
    );
    let quarter = shown_in(
        &serialiser_in(Format::Scientific),
        &exact(DEFAULT_PRECISION, 1, 4),
        Form::Decimal,
    );
    assert_eq!(
        (quarter.text.as_str(), quarter.approximate),
        ("2.5\u{d7}10\u{207b}\u{b9}", false)
    );
}

/// Verifies: Q-601 (marked where rounded; a value without its exact
/// rational). Technique: partition -- a transcendental value, an irrational
/// root, a complex value, the imaginary unit, a sum its float rounds to an
/// integer, an infinity held as its bits, a large integer written in
/// scientific notation, and one small enough to be written whole. Oracle:
/// Q-601 as the coordinator ruled it on 2026-12-25: a value without its
/// exact rational is marked, `1 + e^-10000` shown as `1` above all.
#[test]
fn a_value_without_its_exact_rational_is_marked() {
    let serialiser = serialiser_in(Format::Automatic);
    let pi = Number::pi(DEFAULT_PRECISION);
    let root = value_of("\u{221a}2").unwrap_or_else(|why| panic!("{why}"));
    let complex = value_of("1+2i").unwrap_or_else(|why| panic!("{why}"));
    let unit = value_of("i").unwrap_or_else(|why| panic!("{why}"));
    for number in [pi, root, complex, unit] {
        let decimal = shown_in(&serialiser, &number, Form::ImproperFraction);
        assert_eq!(decimal.form, Form::Decimal);
        assert!(decimal.approximate, "{}", decimal.text);
    }
    let almost_one = value_of("1+e^(\u{2212}10000)").unwrap_or_else(|why| panic!("{why}"));
    let shown = shown_in(&serialiser, &almost_one, Form::Decimal);
    assert_eq!(
        (shown.text.as_str(), shown.approximate),
        ("1", true),
        "a float that rounded to an integer is no exact integer"
    );
    let infinity = Number::double(64, f64::INFINITY);
    assert!(!shown_in(&serialiser, &infinity, Form::Decimal).approximate);
    let large = Number::of_rational(
        DEFAULT_PRECISION,
        Rational::from(Integer::natural_power(2, 100).expect("within the bound")),
    );
    let written = shown_in(&serialiser, &large, Form::Decimal);
    assert!(written.text.contains('\u{d7}'), "{}", written.text);
    assert!(written.approximate);
    let whole = shown_in(
        &serialiser,
        &Number::integer(DEFAULT_PRECISION, 123_456_789),
        Form::Decimal,
    );
    assert_eq!(
        (whole.text.as_str(), whole.approximate),
        ("123456789", false)
    );
}

/// Verifies: Q-601 (an exact result is shown as one) and the number
/// module's exact operations. Technique: partition over the operations
/// that keep the exact rational -- the factorial of an integer, a rational
/// root, the absolute value, floor, ceiling, rounding of both signs and of
/// a half, the integer and the fractional component, the modulo -- on
/// negative fractions where the sign decides. Oracle: rational arithmetic
/// by hand -- 5! = 120, \u{221a}16 = 4, \u{221b}(\u{2212}27/8) = \u{2212}3/2,
/// \u{230a}\u{2212}7/4\u{230b} = \u{2212}2 and so on -- and Q-601: the
/// result keeps its rational, is not marked, and a fraction offers its
/// fractions.
#[test]
fn exact_operations_keep_the_rational_and_show_unmarked() {
    let serialiser = serialiser_in(Format::Automatic);
    let cases: [(&str, i64, i64); 16] = [
        ("5!", 120, 1),
        ("0!", 1, 1),
        ("\u{221a}16", 4, 1),
        ("\u{221a}(9\u{f7}4)", 3, 2),
        ("\u{221b}(\u{2212}27\u{f7}8)", -3, 2),
        ("|\u{2212}7\u{f7}4|", 7, 4),
        ("floor(\u{2212}7\u{f7}4)", -2, 1),
        ("floor(7\u{f7}4)", 1, 1),
        ("ceil(\u{2212}7\u{f7}4)", -1, 1),
        ("ceil(7\u{f7}4)", 2, 1),
        ("round(5\u{f7}2)", 3, 1),
        ("round(\u{2212}5\u{f7}2)", -3, 1),
        ("int(\u{2212}7\u{f7}4)", -1, 1),
        ("frac(\u{2212}7\u{f7}4)", -3, 4),
        ("7 mod 3", 1, 1),
        ("\u{2212}7 mod 3", 2, 1),
    ];
    for (expression, numerator, denominator) in cases {
        let number = value_of(expression).unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(
            number.exact(),
            Some(&Rational::fraction(numerator, denominator)),
            "{expression}"
        );
        let decimal = shown_in(&serialiser, &number, Form::Decimal);
        assert!(!decimal.approximate, "{expression}: {}", decimal.text);
    }
    let absolute = value_of("|\u{2212}7\u{f7}4|").unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        serialiser.forms(&absolute, &display_budget()),
        ENDING_BEYOND_ONE,
        "a fraction made exactly offers its fractions"
    );
    for inexact in [
        "\u{221a}2",
        "\u{221a}(\u{2212}4)",
        "0.5!",
        "round(\u{3c0})",
        "floor(\u{3c0})",
        "ceil(\u{3c0})",
        "int(\u{3c0})",
        "frac(\u{3c0})",
        "|\u{2212}\u{3c0}|",
        "\u{3c0} mod 3",
    ] {
        let number = value_of(inexact).unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(number.exact(), None, "{inexact} has no rational");
    }
}

/// Verifies: Q-601 at the bound of exactness. Technique: boundary -- a
/// denominator that keeps the rational at [`EXACT_BITS`], and one a bit
/// past it, where the number gives its rational up. Oracle: the number's
/// documentation (the rational kept up to `EXACT_BITS`) and Q-601: at the
/// edge the fraction is offered, as far as the budget allows its digits,
/// and is exact; past it the toggle goes and the marker appears.
#[test]
fn the_fractions_go_and_the_marker_comes_past_the_exact_bound() {
    let serialiser = serialiser_in(Format::Automatic);
    let unbounded = || {
        Budget::new(Limits {
            output_digits: 0,
            ..Limits::interactive()
        })
    };
    let at = |bits: u32| {
        let power = Integer::natural_power(2, bits).expect("within the bound");
        Number::of_rational(DEFAULT_PRECISION, Rational::fraction(1, power))
    };
    // One bit of numerator and EXACT_BITS - 1 of denominator.
    let edge = at(EXACT_BITS - 2);
    assert!(edge.exact().is_some());
    assert_eq!(
        serialiser.forms(&edge, &unbounded()),
        [Form::Decimal, Form::ImproperFraction]
    );
    assert_eq!(serialiser.forms(&edge, &display_budget()), [Form::Decimal]);
    let fraction = serialiser
        .show(&edge, Form::ImproperFraction, &mut unbounded())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!fraction.approximate);
    assert!(fraction.text.starts_with("1\u{2044}"));
    let past = at(EXACT_BITS - 1);
    assert!(past.exact().is_none());
    assert_eq!(serialiser.forms(&past, &unbounded()), [Form::Decimal]);
    let decimal = shown_in(&serialiser, &past, Form::ImproperFraction);
    assert_eq!(decimal.form, Form::Decimal);
    assert!(decimal.approximate);
    let rounded = shown_in(&serialiser, &edge, Form::Decimal);
    assert!(rounded.approximate, "{}", rounded.text);
}

/// Verifies: Q-601 (a fraction typed or pasted is the value). Technique:
/// partition and boundary of the literal's grammar -- a fraction, a mixed
/// number, a sign, a zero denominator, missing digits, a thin space without
/// a fraction after it. Oracle: The Unicode Standard, section 6.2 (digits,
/// FRACTION SLASH, digits; a whole number set apart by a space), and the
/// lexer's documentation: what is no number is malformed.
#[test]
fn a_fraction_as_unicode_writes_one_is_a_number() {
    for (text, numerator, denominator) in [
        ("7\u{2044}4", 7, 4),
        ("1\u{2009}3\u{2044}4", 7, 4),
        ("\u{2212}1\u{2009}3\u{2044}4", -7, 4),
        ("1\u{2009}5\u{2044}4", 9, 4),
        ("0\u{2044}9", 0, 1),
        ("12\u{2044}8", 3, 2),
    ] {
        assert_eq!(
            fraction_value(text),
            Rational::fraction(numerator, denominator),
            "{text:?}"
        );
    }
    let sum = value_of("1\u{2009}3\u{2044}4+1\u{2044}4").unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(sum.exact(), Some(&Rational::from(2)));
    // A fraction is one number: the cube root of eight, not eight thirds.
    let root = value_of("8^1\u{2044}3").unwrap_or_else(|why| panic!("{why}"));
    assert!(
        (root.to_double() - 2.0).abs() < 1e-12,
        "{}",
        root.to_double()
    );
    for malformed in [
        "7\u{2044}0",
        "7\u{2044}",
        "\u{2044}4",
        "1\u{2009}3",
        "1\u{2009}\u{2044}4",
        "1\u{2009}3\u{2044}",
        "1\u{2009}3\u{2044}4\u{2044}5",
        "1.5\u{2044}2",
        "\u{2009}3\u{2044}4",
    ] {
        assert!(
            literal::read(malformed, 10, DEFAULT_PRECISION).is_err(),
            "{malformed:?} is no literal"
        );
        assert!(value_of(malformed).is_err(), "{malformed:?} is no number");
    }
}

/// A session on an empty display in the C locale's way of writing numbers.
fn empty_session() -> Session {
    let editor = Editor::new(
        Settings::default(),
        Serialiser::new(Format::Automatic, 10, 9),
    );
    Session::new(editor)
}

/// Shows `expression` and presses `=`, running every job it leads to.
fn solved(session: &mut Session, expression: &str) {
    session.editor_mut().set(expression);
    let mut job = session
        .solve(
            &Variables::new(),
            &Functions::new(),
            &Units::english(),
            ENGLISH_KEYWORDS,
            || Ok::<_, Infallible>(RandomStream::seeded(17)),
        )
        .unwrap_or_else(|never| match never {});
    while let Some(running) = job {
        job = session.finish(running.run()).job;
    }
}

/// What the display shows: its text, its form and its marker.
fn display(session: &Session) -> (String, Form, bool) {
    let editor = session.editor();
    (editor.display(), editor.form(), editor.is_approximate())
}

/// Verifies: Q-601 (the toggle). Technique: state transition -- a result,
/// the toggle round its forms, a new calculation, undo and redo. Oracle:
/// Q-601's example and the editor's documentation: every result starts as
/// a decimal, the toggle cycles the forms the result offers, a toggle is
/// one step of the history.
#[test]
fn the_toggle_cycles_the_forms_and_a_new_result_starts_as_a_decimal() {
    let mut session = empty_session();
    solved(&mut session, "7\u{f7}4");
    assert_eq!(session.editor().forms(), ENDING_BEYOND_ONE);
    let mut seen = vec![display(&session)];
    for _ in 0..3 {
        session.editor_mut().switch_form();
        seen.push(display(&session));
    }
    assert_eq!(
        seen,
        [
            ("1.75".to_owned(), Form::Decimal, false),
            ("7\u{2044}4".to_owned(), Form::ImproperFraction, false),
            ("1\u{2009}3\u{2044}4".to_owned(), Form::MixedNumber, false),
            ("1.75".to_owned(), Form::Decimal, false),
        ]
    );
    session.editor_mut().switch_form();
    solved(&mut session, "1\u{f7}3");
    assert_eq!(
        display(&session),
        ("0.333333333".to_owned(), Form::Decimal, true)
    );
    session.editor_mut().switch_form();
    assert_eq!(
        display(&session),
        ("1\u{2044}3".to_owned(), Form::ImproperFraction, false)
    );
    session.editor_mut().undo();
    assert_eq!(
        display(&session),
        ("0.333333333".to_owned(), Form::Decimal, true)
    );
    session.editor_mut().redo();
    assert_eq!(
        display(&session),
        ("1\u{2044}3".to_owned(), Form::ImproperFraction, false)
    );
    let answer = session.editor().answer().exact().cloned();
    assert_eq!(
        answer,
        Some(Rational::fraction(1, 3)),
        "the answer stays exact"
    );
}

/// Verifies: Q-601 (a result's form among the display's other states).
/// Technique: state transition -- an integer result, an edit after a
/// result, a change of accuracy, a change of base. Oracle: the editor's
/// documentation: the toggle is offered only while the display shows the
/// result alone, a reformat keeps the form where the result still offers
/// it, and a base without fractions writes the decimal.
#[test]
fn the_toggle_follows_the_display() {
    let mut session = empty_session();
    solved(&mut session, "6\u{f7}3");
    assert!(session.editor().forms().len() < 2);
    session.editor_mut().switch_form();
    assert_eq!(display(&session), ("2".to_owned(), Form::Decimal, false));
    solved(&mut session, "1\u{f7}8");
    session.editor_mut().switch_form();
    session.editor_mut().set_accuracy(2);
    assert_eq!(
        display(&session),
        ("1\u{2044}8".to_owned(), Form::ImproperFraction, false)
    );
    session.editor_mut().switch_form();
    assert_eq!(display(&session), ("0.13".to_owned(), Form::Decimal, true));
    session.editor_mut().switch_form();
    session.editor_mut().insert("+1");
    assert_eq!(session.editor().forms(), Vec::<Form>::new());
    assert!(!session.editor().is_approximate());
    session.editor_mut().undo();
    assert_eq!(session.editor().form(), Form::ImproperFraction);
    session.editor_mut().set_base(16);
    assert_eq!(session.editor().form(), Form::Decimal);
    assert_eq!(session.editor().forms(), [Form::Decimal]);
}

/// Verifies: Q-601 with digit groups (roadmap M12.53's digit groups row).
/// Technique: partition -- a separator that is no space, the space, the
/// narrow no-break space. Oracle: the form module's documentation: a
/// fraction's digits are grouped as a decimal's integer digits are, but a
/// mixed number's not where the groups are set apart by a space, its thin
/// space being then its only space.
#[test]
fn a_mixed_number_has_one_space() {
    let value = exact(DEFAULT_PRECISION, 8_641_970, 7);
    let cases = [
        (',', "8,641,970\u{2044}7", "1,234,567\u{2009}1\u{2044}7"),
        (' ', "8 641 970\u{2044}7", "1234567\u{2009}1\u{2044}7"),
        (
            '\u{202f}',
            "8\u{202f}641\u{202f}970\u{2044}7",
            "1234567\u{2009}1\u{2044}7",
        ),
    ];
    for (separator, improper, mixed) in cases {
        let mut serialiser = serialiser_in(Format::Automatic);
        serialiser.separator = separator;
        serialiser.show_separators = true;
        assert_eq!(
            [
                shown_in(&serialiser, &value, Form::ImproperFraction).text,
                shown_in(&serialiser, &value, Form::MixedNumber).text,
            ],
            [improper, mixed],
            "{separator:?}"
        );
    }
}

/// Verifies: the read-back's bound (`Serialiser::read_back`): a power of
/// the base longer than `EXACT_BITS` bits, counted as the exponent's
/// places times four bits a decimal digit, is never built. Technique:
/// boundary -- the greatest exponent within the bound, one past it, and
/// one far past it, 10^4000000 of about 13 million bits. Oracle: the
/// documented bound, `\u{2308}log2 10\u{2309} = 4` bits a place.
#[test]
fn a_read_back_builds_no_power_beyond_the_exact_bound() {
    let serialiser = serialiser_in(Format::Scientific);
    let superscript = |places: u32| -> String {
        places
            .to_string()
            .chars()
            .filter_map(|digit| {
                let value = usize::try_from(digit.to_digit(10)?).ok()?;
                SUPERSCRIPTS.get(value).copied()
            })
            .collect()
    };
    let within = EXACT_BITS / 4;
    let read = |places: u32| {
        serialiser.read_back(
            &format!("1\u{d7}10{}", superscript(places)),
            DEFAULT_PRECISION,
        )
    };
    assert_eq!(
        read(within),
        Integer::natural_power(10, within).map(Rational::from)
    );
    assert_eq!(read(within + 1), None);
    assert_eq!(read(4_000_000), None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: the number module's exact rounding (Q-601: an exact
    /// result shown as one). Technique: property, over every fraction of
    /// `i64` terms. Oracle: Rust's integer arithmetic on `i128` -- the
    /// Euclidean quotient by a positive denominator is the floor, truncating
    /// division the integer component, and `(2|p| + q) / 2q` the rounding a
    /// half away from zero -- independent of GMP and MPFR.
    #[test]
    fn floor_ceiling_rounding_and_components_are_exact(
        numerator in any::<i64>(),
        denominator in 1..i64::MAX,
    ) {
        let value = Rational::fraction(numerator, denominator);
        let number = Number::of_rational(DEFAULT_PRECISION, value.clone());
        let (p, q) = (i128::from(numerator), i128::from(denominator));
        let rounded = (2 * p.abs() + q) / (2 * q) * p.signum();
        let integer = |value: i128| {
            i64::try_from(value).ok().map(|value| Rational::from(Integer::from(value)))
        };
        let operations = [
            ("floor", number.floor().ok(), integer(p.div_euclid(q))),
            ("ceiling", number.ceiling().ok(), integer(-(-p).div_euclid(q))),
            ("round", number.round().ok(), integer(rounded)),
            ("int", Some(number.integer_component()), integer(p / q)),
            ("absolute", Some(number.absolute()), Some(Rational::fraction(numerator.unsigned_abs(), denominator.unsigned_abs()))),
        ];
        for (name, result, expected) in operations {
            prop_assert_eq!(result.and_then(|result| result.exact().cloned()), expected, "{}", name);
        }
        let fraction = number.fractional_component();
        prop_assert_eq!(
            fraction.exact().cloned(),
            integer(p / q).map(|whole| value - whole)
        );
    }
}

/// Verifies: Q-601 (a history's answer shown as the display shows it, in
/// its own base). Technique: partition -- an exact fraction in decimal, the
/// same in hexadecimal, and a value the serialiser refuses: a finite number
/// whose float is infinite. Oracle: Q-601's forms (fractions in decimal
/// only) and the serialiser's documented refusal, upstream's "Overflow
/// error", shown as zero, unmarked.
#[test]
fn an_answer_is_shown_in_its_base_or_as_zero() {
    let editor = Editor::new(Settings::default(), serialiser_in(Format::Automatic));
    let fraction = exact(DEFAULT_PRECISION, 7, 4);
    assert_eq!(editor.forms_in_base(&fraction, 10), ENDING_BEYOND_ONE);
    assert_eq!(
        editor.shown_in_base(&fraction, 10, Form::ImproperFraction),
        Shown {
            text: "7\u{2044}4".to_owned(),
            form: Form::ImproperFraction,
            approximate: false,
        }
    );
    assert_eq!(editor.forms_in_base(&fraction, 16), [Form::Decimal]);
    assert_eq!(
        editor
            .shown_in_base(&fraction, 16, Form::ImproperFraction)
            .form,
        Form::Decimal
    );
    let infinite =
        Number::of_real(Float::from(1u32).quotient(&Float::from(0u32), DEFAULT_PRECISION));
    assert_eq!(
        editor.shown_in_base(&infinite, 10, Form::ImproperFraction),
        Shown {
            text: "0".to_owned(),
            form: Form::Decimal,
            approximate: false,
        }
    );
}

/// The digits of a recurring decimal as the serialiser writes it, in the
/// C locale: the integer digits, the digits before the period and the
/// period's, each period digit followed by U+0305; nothing for other text.
fn recurring_parts(text: &str) -> Option<(String, String, String)> {
    let unsigned = text.strip_prefix('\u{2212}').unwrap_or(text);
    let (whole, fraction) = unsigned.split_once('.')?;
    let characters: Vec<char> = fraction.chars().collect();
    let first = characters
        .iter()
        .position(|character| *character == OVERLINE)?;
    let before: String = characters[..first - 1].iter().collect();
    let period: String = characters[first - 1..].iter().step_by(2).collect();
    let marks = characters[first - 1..].iter().skip(1).step_by(2);
    marks
        .clone()
        .all(|character| *character == OVERLINE)
        .then(|| (whole.to_owned(), before, period))
        .filter(|_| marks.count() * 2 == characters.len() - (first - 1))
}

/// The value of a recurring decimal's parts by rational arithmetic, the
/// period summed as a geometric series: `w + b/10^m + r/(10^m (10^k - 1))`.
fn recurring_value(whole: &str, before: &str, period: &str) -> Option<Rational> {
    let integer = |digits: &str| {
        if digits.is_empty() {
            Some(Integer::new())
        } else {
            Integer::read(digits, 10).ok()
        }
    };
    let power = |digits: &str| Integer::natural_power(10, u32::try_from(digits.len()).ok()?);
    let scale = power(before)?;
    let repeat = power(period)? - Integer::from(1);
    Some(
        Rational::from(integer(whole)?)
            + Rational::fraction(integer(before)?, scale.clone())
            + Rational::fraction(integer(period)?, scale * repeat),
    )
}

/// The value of a continued fraction as the serialiser writes it, its
/// terms folded from the last by rational arithmetic; nothing for a text
/// cut short or no such text.
fn continued_value(text: &str) -> Option<Rational> {
    let inner = text.strip_prefix('[')?.strip_suffix(']')?;
    let (first, rest) = inner.split_once("; ").unwrap_or((inner, ""));
    let integer = |term: &str| match term.strip_prefix('\u{2212}') {
        Some(digits) => Integer::read(digits, 10).ok().map(|value| -value),
        None => Integer::read(term, 10).ok(),
    };
    let mut terms = vec![integer(first)?];
    for term in rest.split(", ").filter(|term| !term.is_empty()) {
        terms.push(integer(term)?);
    }
    let last = Rational::from(terms.pop()?);
    Some(terms.into_iter().rev().fold(last, |value, term| {
        Rational::from(term) + value.reciprocal()
    }))
}

/// The digits before a rational's period and the period's length, where
/// its digits recur, by the definition rather than the module's search:
/// the reduced denominator without its factors 2 and 5 is `m`, the period
/// the least `k` with `m` dividing `10^k - 1`, found by trying every `k`
/// up to `m` (a period is shorter than its modulus), of a small `m`.
fn period_by_powers(value: &Rational) -> Option<(u64, u32)> {
    let mut rest = value.denominator().clone();
    let twos = rest.remove_factor(&Integer::from(2));
    let fives = rest.remove_factor(&Integer::from(5));
    let modulus = rest.to_u64().filter(|modulus| *modulus > 1)?;
    let mut power = 10 % modulus;
    let mut period = 1u32;
    while power != 1 {
        power = power * 10 % modulus;
        period += 1;
    }
    Some((twos.max(fives), period))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M12.83 (the recurring decimal, written and read). Technique:
    /// metamorphic -- the written form read back, by the literal reader and
    /// as an expression -- and property, over rationals of an `i64`
    /// numerator and a denominator `2^a 5^b m`, `m` below 1,500. Oracle:
    /// rational arithmetic on the text's digits ([`recurring_value`]) and
    /// number theory ([`period_by_powers`]): the period's length is the
    /// order of 10 modulo the reduced denominator without its factors 2
    /// and 5, the digits before it the larger exponent of those; the form
    /// is exact and unmarked.
    #[test]
    fn a_recurring_decimal_is_its_value_and_reads_back_as_it(
        numerator in any::<i64>(),
        twos in 0u32..40,
        fives in 0u32..20,
        rest in 1u32..1500,
    ) {
        let denominator = Integer::natural_power(2, twos).unwrap_or_default()
            * Integer::natural_power(5, fives).unwrap_or_default()
            * Integer::from(rest);
        let value = Rational::fraction(numerator, denominator);
        let number = Number::of_rational(DEFAULT_PRECISION, value.clone());
        let serialiser = serialiser_in(Format::Automatic);
        let offered = serialiser.forms(&number, &display_budget());
        let Some((pre_period, period)) = period_by_powers(&value)
            .filter(|(_, period)| *period <= PERIOD_BOUND)
        else {
            prop_assert!(!offered.contains(&Form::RecurringDecimal));
            return Ok(());
        };
        prop_assert!(offered.contains(&Form::RecurringDecimal));
        let shown = shown_in(&serialiser, &number, Form::RecurringDecimal);
        prop_assert!(!shown.approximate);
        let (whole, before, digits) = recurring_parts(&shown.text)
            .unwrap_or_else(|| panic!("{:?} is a recurring decimal", shown.text));
        prop_assert_eq!(
            (u64::try_from(before.len()).unwrap_or(u64::MAX), u32::try_from(digits.len()).unwrap_or(u32::MAX)),
            (pre_period, period)
        );
        let read = recurring_value(&whole, &before, &digits)
            .map(|magnitude| if *value.numerator() < 0 { -magnitude } else { magnitude });
        prop_assert_eq!(read.as_ref(), Some(&value));
        prop_assert_eq!(fraction_value(&shown.text), value);
    }

    /// Verifies: M12.83 (the continued fraction, exact for a rational).
    /// Technique: property, over every exact rational. Oracle: rational
    /// arithmetic -- the written terms folded from the last
    /// ([`continued_value`]) are the value; the text is never cut nor
    /// marked.
    #[test]
    fn an_exact_continued_fraction_is_written_whole(value in any_fraction()) {
        let number = Number::of_rational(DEFAULT_PRECISION, value.clone());
        let shown = shown_in(&serialiser_in(Format::Scientific), &number, Form::ContinuedFraction);
        prop_assert_eq!(shown.form, Form::ContinuedFraction);
        let cut = shown.text.contains('\u{2026}');
        prop_assert!(!shown.approximate && !cut, "{} is whole", shown.text);
        prop_assert_eq!(continued_value(&shown.text), Some(value));
    }
}

/// Verifies: M12.83 (recurring decimals at their boundaries). Technique:
/// boundary -- 1/7 (period 6), 1/6 and -1/6 (a pre-period, a sign), 22/7
/// (an integer part), 1/97 (period 96), a period at the bound and one past
/// it, an ending decimal, an integer, a grouped integer part and the
/// German radix. Oracle: number theory and the form's documentation; past
/// the bound the decimal is shown, marked.
#[test]
fn recurring_decimals_at_their_boundaries() {
    let serialiser = serialiser_in(Format::Automatic);
    let recurring = |numerator: i64, denominator: i64| {
        shown_in(
            &serialiser,
            &exact(DEFAULT_PRECISION, numerator, denominator),
            Form::RecurringDecimal,
        )
    };
    let overlined =
        |digits: &str| -> String { digits.chars().flat_map(|digit| [digit, OVERLINE]).collect() };
    assert_eq!(recurring(1, 7).text, format!("0.{}", overlined("142857")));
    assert_eq!(recurring(1, 6).text, format!("0.1{}", overlined("6")));
    assert_eq!(
        recurring(-1, 6).text,
        format!("\u{2212}0.1{}", overlined("6"))
    );
    assert_eq!(recurring(22, 7).text, format!("3.{}", overlined("142857")));
    assert_eq!(
        recurring(1, 97).text.matches(OVERLINE).count(),
        96,
        "1/97's period"
    );
    for ending in [(7, 4), (5, 1), (-3, 8)] {
        let shown = recurring(ending.0, ending.1);
        assert_eq!(shown.form, Form::Decimal, "{ending:?} ends");
    }
    let nines = |digits: u32| {
        Number::of_rational(
            DEFAULT_PRECISION,
            Rational::fraction(
                1,
                Integer::natural_power(10, digits).unwrap_or_default() - Integer::from(1),
            ),
        )
    };
    let at = shown_in(&serialiser, &nines(PERIOD_BOUND), Form::RecurringDecimal);
    assert_eq!(
        (at.form, at.text.matches(OVERLINE).count()),
        (Form::RecurringDecimal, 1000)
    );
    let past = shown_in(
        &serialiser,
        &nines(PERIOD_BOUND + 1),
        Form::RecurringDecimal,
    );
    assert_eq!((past.form, past.approximate), (Form::Decimal, true));
    assert!(
        !serialiser
            .forms(&nines(PERIOD_BOUND + 1), &display_budget())
            .contains(&Form::RecurringDecimal)
    );
    let mut german = serialiser_in(Format::Automatic);
    german.radix = ',';
    german.separator = '.';
    german.show_separators = true;
    assert_eq!(
        shown_in(
            &german,
            &exact(DEFAULT_PRECISION, 1_234_567, 3),
            Form::RecurringDecimal
        )
        .text,
        format!("411.522,{}", overlined("3"))
    );
}

/// Verifies: M12.83 (the continued fraction written). Technique: partition
/// -- an exact proper and improper fraction, a negative one, an integer,
/// zero, a float of \u{3c0} at nine digits and at none, a float that is a
/// short binary fraction, a complex value, a value in hexadecimal, a
/// fraction at the budget's digits and one past them. Oracle:
/// the form's documentation: an exact value's terms whole and unmarked; a
/// float's terms until the convergent is within the accuracy, then
/// U+2026, marked; neither complex values nor other bases have one, nor a
/// value whose fraction has more digits than the budget's (the bound the
/// fractions keep, `fraction_digits`: 355 and 113 are three digits each).
#[test]
fn a_continued_fraction_is_written_whole_or_cut_at_the_accuracy() {
    let serialiser = serialiser_in(Format::Automatic);
    let continued = |serialiser: &Serialiser, number: &Number| {
        let shown = shown_in(serialiser, number, Form::ContinuedFraction);
        (shown.text, shown.form, shown.approximate)
    };
    let of = |numerator: i64, denominator: i64| exact(DEFAULT_PRECISION, numerator, denominator);
    let whole = |text: &str| (text.to_owned(), Form::ContinuedFraction, false);
    assert_eq!(continued(&serialiser, &of(7, 4)), whole("[1; 1, 3]"));
    assert_eq!(continued(&serialiser, &of(3, 7)), whole("[0; 2, 3]"));
    assert_eq!(continued(&serialiser, &of(-7, 4)), whole("[\u{2212}2; 4]"));
    assert_eq!(continued(&serialiser, &of(5, 1)), whole("[5]"));
    assert_eq!(continued(&serialiser, &of(0, 1)), whole("[0]"));
    let pi = Number::pi(DEFAULT_PRECISION);
    assert_eq!(
        continued(&serialiser, &pi),
        (
            "[3; 7, 15, 1, 292, \u{2026}]".to_owned(),
            Form::ContinuedFraction,
            true
        )
    );
    assert_eq!(
        continued(&Serialiser::new(Format::Automatic, 10, 0), &pi),
        ("[3; \u{2026}]".to_owned(), Form::ContinuedFraction, true)
    );
    let half = Number::of_real(Float::from(0.5));
    assert_eq!(
        continued(&serialiser, &half),
        ("[0; 2]".to_owned(), Form::ContinuedFraction, true),
        "a float's terms end, and it is marked as every float is"
    );
    let complex = Number::complex(&of(1, 2), &of(1, 1));
    assert_eq!(continued(&serialiser, &complex).1, Form::Decimal);
    assert_eq!(
        continued(&Serialiser::new(Format::Automatic, 16, 9), &of(7, 4)).1,
        Form::Decimal
    );
    let digits = |output_digits: usize| {
        Budget::new(Limits {
            output_digits,
            ..Limits::interactive()
        })
    };
    let shown_within = |output_digits: usize| {
        serialiser
            .show(
                &of(355, 113),
                Form::ContinuedFraction,
                &mut digits(output_digits),
            )
            .map(|shown| shown.form)
            .map_err(|error| atomos_error::said(&error))
    };
    assert_eq!(
        shown_within(6),
        Ok(Form::ContinuedFraction),
        "at the budget"
    );
    assert_eq!(
        shown_within(5),
        Ok(Form::Decimal),
        "past the budget's digits the decimal stands, as for a fraction"
    );
}

/// The evaluation of an expression: the form it asks its value to be shown
/// in, and its exact value.
fn evaluated_form(expression: &str) -> (Form, Option<Rational>) {
    let variables = Variables::new();
    let functions = Functions::new();
    let units = Units::english();
    let environment = Environment {
        settings: Settings::default(),
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let evaluation = equation::evaluate(expression, &environment, None, &mut display_budget())
        .unwrap_or_else(|error| panic!("{expression}: {}", atomos_error::said(&error)));
    (evaluation.form, evaluation.value.exact().cloned())
}

/// Verifies: M12.83 (a function about a form names it). Technique:
/// partition -- one call of `cfrac`, `fromcfrac` and `bestfrac`, each
/// inside a longer expression, raised to a power, and another function's
/// call. Oracle: the function table's documentation: one call is shown in
/// the function's form, its value unchanged; inside a longer expression
/// the value is an ordinary number, shown as a decimal first.
#[test]
fn a_calculation_that_is_one_call_shows_the_function_s_form() {
    let fraction =
        |numerator: i64, denominator: i64| Some(Rational::fraction(numerator, denominator));
    assert_eq!(
        evaluated_form("cfrac(7\u{f7}4)"),
        (Form::ContinuedFraction, fraction(7, 4))
    );
    assert_eq!(
        evaluated_form("CFRAC(7\u{f7}4)"),
        (Form::ContinuedFraction, fraction(7, 4))
    );
    assert_eq!(
        evaluated_form("cfrac(7\u{f7}4)+1"),
        (Form::Decimal, fraction(11, 4))
    );
    assert_eq!(
        evaluated_form("cfrac(7\u{f7}4)\u{b2}"),
        (Form::Decimal, fraction(49, 16))
    );
    assert_eq!(
        evaluated_form("fromcfrac(1;1;3)"),
        (Form::ImproperFraction, fraction(7, 4))
    );
    assert_eq!(
        evaluated_form("fromcfrac(\u{2212}2;4)"),
        (Form::ImproperFraction, fraction(-7, 4))
    );
    assert_eq!(
        evaluated_form("bestfrac(\u{3c0};1000)"),
        (Form::ImproperFraction, fraction(355, 113))
    );
    assert_eq!(
        evaluated_form("abs(\u{2212}7\u{f7}4)"),
        (Form::Decimal, fraction(7, 4))
    );
}

/// Verifies: M12.83 (the recurring decimal is read as it is written).
/// Technique: partition -- a period alone, after digits, of two digits, of
/// nines, inside an expression, and malformed texts: a plain digit after
/// the period, an overline on the integer part, one with no digit, a
/// doubled one, one alone; and the brackets other countries write a period
/// with, which already say "times". Oracle: rational arithmetic and the
/// literal reader's documentation; every refusal is an error.
#[test]
fn a_recurring_decimal_is_read_as_it_is_written() {
    for (text, numerator, denominator) in [
        ("0.3\u{305}", 1, 3),
        ("0.16\u{305}", 1, 6),
        ("1.2\u{305}3\u{305}", 122, 99),
        ("0.9\u{305}", 1, 1),
        (
            "\u{2212}0.1\u{305}4\u{305}2\u{305}8\u{305}5\u{305}7\u{305}",
            -1,
            7,
        ),
    ] {
        assert_eq!(
            fraction_value(text),
            Rational::fraction(numerator, denominator),
            "{text:?}"
        );
    }
    let tripled = value_of("0.3\u{305}\u{d7}3").unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(tripled.exact(), Some(&Rational::from(1)));
    let bracketed = value_of("0.1(6)").unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        bracketed.exact(),
        Some(&Rational::fraction(3, 5)),
        "brackets multiply"
    );
    for malformed in [
        "0.3\u{305}2",
        "3\u{305}",
        "3\u{305}.5",
        "0.\u{305}",
        "0.3\u{305}\u{305}",
        "\u{305}",
        "\u{305}1",
    ] {
        assert!(
            literal::read(malformed, 10, DEFAULT_PRECISION).is_err(),
            "{malformed:?} is no literal"
        );
        assert!(value_of(malformed).is_err(), "{malformed:?} is no number");
    }
}

/// Verifies: M12.83 (the switch and a form only a function asks for).
/// Technique: state transition -- a continued fraction shown, the switch
/// away from it and on round the forms, and 1/6 round its four forms.
/// Oracle: the editor's documentation: the form shown is offered last
/// while shown and left by the switch; a recurring decimal is the fourth
/// form, after the three of Q-601.
#[test]
fn the_switch_leaves_a_continued_fraction_and_reaches_the_recurring_decimal() {
    let mut session = empty_session();
    solved(&mut session, "cfrac(7\u{f7}4)");
    assert_eq!(
        display(&session),
        ("[1; 1, 3]".to_owned(), Form::ContinuedFraction, false)
    );
    assert_eq!(
        session.editor().forms(),
        [
            Form::Decimal,
            Form::ImproperFraction,
            Form::MixedNumber,
            Form::ContinuedFraction
        ]
    );
    session.editor_mut().switch_form();
    assert_eq!(display(&session), ("1.75".to_owned(), Form::Decimal, false));
    assert_eq!(session.editor().forms(), ENDING_BEYOND_ONE);
    solved(&mut session, "1\u{f7}6");
    let mut seen = vec![display(&session)];
    for _ in 0..3 {
        session.editor_mut().switch_form();
        seen.push(display(&session));
    }
    assert_eq!(
        seen,
        [
            ("0.166666667".to_owned(), Form::Decimal, true),
            ("1\u{2044}6".to_owned(), Form::ImproperFraction, false),
            ("0.16\u{305}".to_owned(), Form::RecurringDecimal, false),
            ("0.166666667".to_owned(), Form::Decimal, true),
        ]
    );
}

/// Verifies: M12.83 (a period drawn by a line of the view's own face).
/// Technique: partition -- no period, a period alone, a period after a
/// sign of three bytes and digits, a period of one digit. Oracle: the
/// form's documentation: the text without its overlines, each run of
/// overlined digits one byte range of that text.
#[test]
fn a_period_is_drawn_as_one_run_of_digits() {
    assert_eq!(
        form::overlined_digits("1.75"),
        ("1.75".to_owned(), Vec::new())
    );
    assert_eq!(
        form::overlined_digits("0.1\u{305}4\u{305}2\u{305}8\u{305}5\u{305}7\u{305}"),
        ("0.142857".to_owned(), vec![Range { start: 2, end: 8 }])
    );
    assert_eq!(
        form::overlined_digits("\u{2212}0.16\u{305}"),
        ("\u{2212}0.16".to_owned(), vec![Range { start: 6, end: 7 }])
    );
}

/// A cut continued fraction's text without its U+2026, as the terms it
/// shows.
fn uncut(text: &str) -> String {
    text.replace(", \u{2026}", "").replace("; \u{2026}", "")
}

/// The text without its last term, as the terms before it.
fn shorter(text: &str) -> Option<String> {
    let inner = text.strip_suffix(']')?;
    let cut = inner.rfind([',', ';'])?;
    let head = &inner[..cut];
    Some(format!("{head}]"))
}

/// Verifies: M12.83 (a value without its rational cut at the decimals of
/// the accuracy). Technique: boundary and partition -- floats of \u{3c0}
/// times 10^-6, 1 and 10^6 at nine decimals, so that the cut is at the
/// same distance however large the value. Oracle: the form's
/// documentation: the convergent of the terms shown is within 10^-9 of the
/// value, the one before it is not; MPFR's difference, at the value's
/// precision, measures it.
#[test]
fn a_float_s_continued_fraction_is_cut_at_the_decimals_shown() {
    let serialiser = serialiser_in(Format::Automatic);
    let tolerance = 1e-9;
    for scale in [-6_i32, 0, 6] {
        let factor = if scale < 0 {
            exact(DEFAULT_PRECISION, 1, 1_000_000)
        } else {
            exact(DEFAULT_PRECISION, 10_i64.pow(scale.unsigned_abs()), 1)
        };
        let value = Number::pi(DEFAULT_PRECISION).multiply(&factor);
        assert!(value.exact().is_none(), "a float");
        let shown = shown_in(&serialiser, &value, Form::ContinuedFraction);
        assert!(
            shown.approximate && shown.text.contains('\u{2026}'),
            "{}",
            shown.text
        );
        let distance = |text: &str| {
            let fold =
                continued_value(text).unwrap_or_else(|| panic!("{text} is a continued fraction"));
            Float::with_rational(DEFAULT_PRECISION, &fold)
                .difference(value.real(), DEFAULT_PRECISION)
                .absolute(DEFAULT_PRECISION)
                .to_f64()
        };
        let terms = uncut(&shown.text);
        assert!(
            distance(&terms) <= tolerance,
            "{} at 10^{scale}",
            shown.text
        );
        let before = shorter(&terms).unwrap_or_else(|| panic!("{terms} has two terms"));
        assert!(
            distance(&before) > tolerance,
            "{} at 10^{scale}",
            shown.text
        );
    }
}

/// Verifies: M12.83 (an exact continued fraction written up to its bound).
/// Technique: boundary -- a rational of [`TERM_BOUND`] terms, and one of a
/// term more. Oracle: the form's documentation: all terms of the first,
/// unmarked; the second cut after `TERM_BOUND` terms with U+2026, marked.
#[test]
fn an_exact_continued_fraction_is_cut_past_its_bound() {
    let serialiser = serialiser_in(Format::Automatic);
    let of_terms = |count: usize| {
        let mut terms = vec![exact(DEFAULT_PRECISION, 1, 1); count - 1];
        terms.push(exact(DEFAULT_PRECISION, 2, 1));
        Number::of_continued_fraction(&terms, &mut display_budget())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let at = shown_in(&serialiser, &of_terms(TERM_BOUND), Form::ContinuedFraction);
    assert!(!at.approximate);
    assert_eq!(
        at.text.split([';', ',']).count(),
        TERM_BOUND,
        "every term at the bound"
    );
    assert!(at.text.ends_with(", 2]"));
    let past = shown_in(
        &serialiser,
        &of_terms(TERM_BOUND + 1),
        Form::ContinuedFraction,
    );
    assert!(past.approximate);
    assert!(past.text.ends_with(", 1, \u{2026}]"), "cut after the bound");
    assert_eq!(
        past.text.split([';', ',']).count(),
        TERM_BOUND + 1,
        "the bound and U+2026"
    );
}

/// Verifies: M12.83 (a shown answer put back into a calculation, as a
/// history row puts it). Technique: partition -- each form, an exact
/// continued fraction, a cut one, one of a single term, a negative one --
/// and metamorphic: the text put back, evaluated. Oracle: the
/// documentation of `form::insertable`: every form but the continued
/// fraction is put back as written; a continued fraction as the call of
/// `fromcfrac` on its terms, which is its value, or a cut one's last
/// convergent.
#[test]
fn a_shown_answer_goes_back_as_a_calculation_takes_it() {
    let serialiser = serialiser_in(Format::Automatic);
    let seven_quarters = exact(DEFAULT_PRECISION, 7, 4);
    for form in [Form::Decimal, Form::ImproperFraction, Form::MixedNumber] {
        let shown = shown_in(&serialiser, &seven_quarters, form);
        assert_eq!(form::insertable(&shown.text, shown.form), shown.text);
    }
    let sixth = shown_in(
        &serialiser,
        &exact(DEFAULT_PRECISION, 1, 6),
        Form::RecurringDecimal,
    );
    assert_eq!(form::insertable(&sixth.text, sixth.form), "0.16\u{305}");
    for (number, inserted, value) in [
        (
            seven_quarters,
            "fromcfrac(1; 1; 3)",
            Rational::fraction(7, 4),
        ),
        (
            exact(DEFAULT_PRECISION, 5, 1),
            "fromcfrac(5)",
            Rational::from(5),
        ),
        (
            exact(DEFAULT_PRECISION, -7, 4),
            "fromcfrac(\u{2212}2; 4)",
            Rational::fraction(-7, 4),
        ),
        (
            Number::pi(DEFAULT_PRECISION),
            "fromcfrac(3; 7; 15; 1; 292)",
            Rational::fraction(103_993, 33_102),
        ),
    ] {
        let shown = shown_in(&serialiser, &number, Form::ContinuedFraction);
        let text = form::insertable(&shown.text, shown.form);
        assert_eq!(text, inserted);
        let read = value_of(&text).map(|number| number.exact().cloned());
        assert_eq!(read, Ok(Some(value)), "{text}");
    }
}

/// Verifies: M12.83 (a period's digit edited). Technique: state
/// transition -- a recurring decimal shown, Backspace at its end, Delete
/// before a period's digit. Oracle: the editor's documentation: a digit of
/// the period goes with the line over it, so that no line is left alone
/// and no digit without its line.
#[test]
fn a_period_s_digit_is_deleted_with_its_line() {
    let mut session = empty_session();
    solved(&mut session, "1\u{f7}7");
    session.editor_mut().switch_form();
    session.editor_mut().switch_form();
    let seventh = "0.1\u{305}4\u{305}2\u{305}8\u{305}5\u{305}7\u{305}";
    assert_eq!(session.editor().display(), seventh);
    let length = seventh.chars().count();
    session.editor_mut().place_cursor(length);
    session.editor_mut().backspace();
    assert_eq!(
        session.editor().display(),
        "0.1\u{305}4\u{305}2\u{305}8\u{305}5\u{305}"
    );
    session.editor_mut().place_cursor(2);
    session.editor_mut().delete_next();
    assert_eq!(
        session.editor().display(),
        "0.4\u{305}2\u{305}8\u{305}5\u{305}"
    );
    session.editor_mut().place_cursor(1);
    session.editor_mut().delete_next();
    assert_eq!(
        session.editor().display(),
        "04\u{305}2\u{305}8\u{305}5\u{305}",
        "a character without a line goes alone"
    );
}

/// Measures: a continued fraction written at its bound -- an exact
/// rational `2^b / 3^t` of about 10,000, 100,000 and 880,000 digits (the
/// last near the display's bound of a million), whose terms go on past
/// [`TERM_BOUND`], so that every step is taken on numbers as long as the
/// rational; the time of one `show`. The figures stand in the
/// Calculator's port record, section 15, beside `TERM_BOUND`.
#[test]
#[ignore = "a measurement: run it with --ignored when TERM_BOUND or the continued fraction's writing changes, alone, in a release build, with --nocapture"]
fn the_continued_fraction_at_its_bound_is_measured() {
    let serialiser = serialiser_in(Format::Automatic);
    for (twos, threes) in [
        (17_000u32, 10_000u32),
        (170_000, 100_000),
        (1_500_000, 900_000),
    ] {
        let value = Rational::fraction(
            Integer::power_of_two(twos),
            Integer::natural_power(3, threes).unwrap_or_default(),
        );
        let number = Number::of_rational(DEFAULT_PRECISION, value);
        assert!(number.exact().is_some());
        let started = std::time::Instant::now();
        let shown = serialiser
            .show(&number, Form::ContinuedFraction, &mut display_budget())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let taken = started.elapsed();
        assert!(shown.approximate && shown.form == Form::ContinuedFraction);
        println!(
            "bits {} terms {TERM_BOUND}: {taken:?}",
            twos + threes * 1585 / 1000
        );
    }
}

/// Verifies: M12.83, the review's finding 1 (a continued fraction shown
/// and copied as written). Technique: partition -- a continued fraction
/// where the group separator is the comma, and a grouped decimal after it.
/// Oracle: the form's documentation: no locale's separator reads as the
/// comma between a continued fraction's terms, so that the display keeps
/// them as the serialiser wrote them and the copy keeps them too, and the
/// decimal's separators alone go.
#[test]
fn a_continued_fraction_is_copied_with_its_commas() {
    let mut serialiser = Serialiser::new(Format::Automatic, 10, 9);
    serialiser.separator = ',';
    serialiser.show_separators = true;
    let mut session = Session::new(Editor::new(Settings::default(), serialiser));
    solved(&mut session, "cfrac(355\u{f7}113)");
    assert_eq!(session.editor().display(), "[3; 7, 16]");
    assert_eq!(session.editor().copy_text(), "[3; 7, 16]");
    solved(&mut session, "1234567");
    assert_eq!(session.editor().display(), "1,234,567");
    assert_eq!(session.editor().copy_text(), "1234567");
}
