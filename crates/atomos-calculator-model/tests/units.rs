// SPDX-License-Identifier: GPL-3.0-or-later

//! The units of lib/unit.vala: the table against upstream's, every unit
//! converted exactly, the lookup of a symbol as upstream's, and a
//! translation's symbols beside the English ones.

use std::collections::BTreeSet;

use atomos_calculator_model::number::{DEFAULT_PRECISION, Number};
use atomos_calculator_model::units::{self, Error, SYMBOLS_CONTEXT, Units};
use atomos_gettext::Message;
use atomos_multiprecision::{Float, Integer, Rational};
use proptest::prelude::*;

/// The rows of exact conversions, one or more per unit.
const CONVERSIONS: &str = include_str!("fixtures/units/conversions.tsv");

/// The units the fixture leaves to the tests of pi and of the number bases.
const NOT_IN_THE_FIXTURE: [&str; 9] = [
    "degree", "dms", "radian", "gradian", "parsec", "2", "8", "10", "16",
];

/// A fixture's number: an integer, a decimal or a fraction, exactly.
fn rational(written: &str) -> Rational {
    if let Some((numerator, denominator)) = written.split_once('/') {
        return Rational::fraction(integer(numerator), integer(denominator));
    }
    let (whole, fraction) = written.split_once('.').unwrap_or((written, ""));
    let places = u32::try_from(fraction.len())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let digits = integer(&format!("{whole}{fraction}"));
    Rational::fraction(
        digits,
        Integer::natural_power(10, places).unwrap_or_default(),
    )
}

/// An integer as written.
fn integer(written: &str) -> Integer {
    Integer::read(written, 10).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A number of an exact rational, at the program's precision.
fn exactly(value: Rational) -> Number {
    Number::of_rational(DEFAULT_PRECISION, value)
}

/// Whether two numbers agree to all but the last 100 of their 2000 bits.
fn close(found: &Number, expected: &Float) -> bool {
    let difference = found
        .real()
        .difference(expected, DEFAULT_PRECISION)
        .absolute(DEFAULT_PRECISION);
    let bound = expected
        .absolute(DEFAULT_PRECISION)
        .scaled_by_power_of_two(-1900, DEFAULT_PRECISION);
    found.imaginary().is_zero() && difference <= bound
}

/// Pi at the program's precision.
fn pi() -> Float {
    Float::pi(DEFAULT_PRECISION)
}

/// The fixture's rows, split at the tabs, its comments left out.
fn rows() -> impl Iterator<Item = Vec<&'static str>> {
    CONVERSIONS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').collect())
}

/// A conversion that must succeed.
fn converted(units: &Units, value: &Number, from: &str, to: &str) -> Number {
    units
        .convert(value, from, to)
        .unwrap_or_else(|error| panic!("{from} to {to}: {}", atomos_error::said(&error)))
}

#[test]
fn every_fixture_row_converts_exactly_both_ways() {
    let units = Units::english();
    let mut count = 0;
    for row in rows() {
        let [
            value,
            from,
            to,
            from_identifier,
            to_identifier,
            expected,
            _origin,
        ] = row[..]
        else {
            panic!("a row of seven fields: {row:?}");
        };
        let value = rational(value);
        let expected = rational(expected);
        let result = converted(&units, &exactly(value.clone()), from, to);
        assert_eq!(result.exact(), Some(&expected), "{row:?}");
        let back = converted(&units, &result, to, from);
        assert_eq!(back.exact(), Some(&value), "{row:?} back");
        let category = units::categories()
            .iter()
            .find(|category| {
                category.unit(from_identifier).is_some() && category.unit(to_identifier).is_some()
            })
            .unwrap_or_else(|| panic!("a category of {from_identifier} and {to_identifier}"));
        let by_identifier = category.convert(&exactly(value), from_identifier, to_identifier);
        assert_eq!(
            by_identifier.as_ref().and_then(Number::exact),
            Some(&expected),
            "{row:?} by identifier"
        );
        count += 1;
    }
    assert_eq!(count, 128);
}

#[test]
fn the_fixture_converts_every_unit_without_pi() {
    let converted: BTreeSet<&str> = rows().flat_map(|row| [row[3], row[4]]).collect();
    let mut expected = BTreeSet::new();
    for category in units::categories() {
        for unit in &category.units {
            if !NOT_IN_THE_FIXTURE.contains(&unit.identifier) {
                expected.insert(unit.identifier);
            }
        }
    }
    assert_eq!(converted, expected);
}

#[test]
fn the_table_holds_upstreams_categories_in_order() {
    let found: Vec<(&str, &str, usize)> = units::categories()
        .iter()
        .map(|category| {
            (
                category.identifier,
                category.name.identifier,
                category.units.len(),
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            ("angle", "Angle", 4),
            ("length", "Length", 18),
            ("area", "Area", 8),
            ("volume", "Volume", 10),
            ("weight", "Mass", 9),
            ("speed", "Speed", 5),
            ("duration", "Duration", 12),
            ("frequency", "Frequency", 5),
            ("temperature", "Temperature", 4),
            ("energy", "Energy", 10),
            ("pressure", "Pressure", 8),
            ("digitalstorage", "Digital Storage", 35),
            ("numberbase", "Number Base", 4),
        ]
    );
    let first: Vec<&str> = units::categories()
        .iter()
        .map(|category| category.units[0].identifier)
        .collect();
    assert_eq!(
        first,
        [
            "degree",
            "parsec",
            "hectare",
            "cubic-meter",
            "tonne",
            "kilometers-hour",
            "century",
            "hertz",
            "degree-celsius",
            "joule",
            "pascal",
            "bit",
            "2"
        ]
    );
}

#[test]
fn units_are_found_by_their_identifiers_and_only_there() {
    let mut identifiers = BTreeSet::new();
    for category in units::categories() {
        let found = units::category(category.identifier).map(|found| found.identifier);
        assert_eq!(found, Some(category.identifier));
        for unit in &category.units {
            assert!(
                identifiers.insert(unit.identifier),
                "{} twice",
                unit.identifier
            );
            let found = units::unit(category.identifier, unit.identifier).map(|found| found.name);
            assert_eq!(found, Some(unit.name));
        }
    }
    assert!(units::category("currency").is_none());
    assert!(units::unit("currency", "EUR").is_none());
    assert!(units::unit("length", "litre").is_none());
    let length = units::category("length").unwrap_or_else(|| panic!("the length category"));
    assert!(
        length
            .convert(&exactly(Rational::from(1)), "meter", "litre")
            .is_none()
    );
    assert!(
        length
            .convert(&exactly(Rational::from(1)), "litre", "meter")
            .is_none()
    );
}

#[test]
fn unit_names_and_symbol_lists_are_upstreams_messages() {
    let rack = units::unit("length", "rack-unit").unwrap_or_else(|| panic!("the rack unit"));
    assert_eq!(rack.name, Message::new("Rack Units"));
    assert_eq!(rack.symbols, Some(Message::in_context("unit-symbols", "U")));
    let troy = units::unit("weight", "troy-ounce").unwrap_or_else(|| panic!("the troy ounce"));
    assert_eq!(
        troy.english_symbols().collect::<Vec<_>>(),
        ["Troy ounce", "Troy ounces", "ozt"]
    );
    let celsius = units::unit("temperature", "degree-celsius").unwrap_or_else(|| panic!("Celsius"));
    assert_eq!(
        celsius.symbols.map(|symbols| symbols.identifier),
        Some("degC,\u{b0}C,\u{2da}C,C,c,Celsius,celsius")
    );
    let dms = units::unit("angle", "dms").unwrap_or_else(|| panic!("degrees, minutes and seconds"));
    assert_eq!(dms.name.identifier, "Degrees (D\u{b0}M\u{2032}S\u{2033})");
    assert_eq!(dms.symbols, None);
    assert_eq!(dms.english_symbols().count(), 0);
    let binary = units::unit("numberbase", "2").unwrap_or_else(|| panic!("binary"));
    assert_eq!((binary.name.identifier, binary.symbols), ("Binary", None));
}

#[test]
fn the_messages_are_every_name_and_symbol_list_of_the_table() {
    let messages = units::messages();
    // lib/unit.vala's 273 messages, its category "Currency" left out.
    assert_eq!(messages.len(), 272);
    let unique: BTreeSet<Message> = messages.iter().copied().collect();
    assert_eq!(unique.len(), 272);
    assert!(messages.contains(&Message::new("Number Base")));
    assert!(messages.contains(&Message::new("Hexadecimal")));
    assert!(!messages.contains(&Message::new("Currency")));
    let lists = messages
        .iter()
        .filter(|message| message.context == Some(SYMBOLS_CONTEXT))
        .count();
    assert_eq!(lists, 127);
    assert!(messages.iter().all(|message| message.plural.is_none()));
}

#[test]
fn no_english_symbol_is_written_twice_within_a_category() {
    for category in units::categories() {
        let mut seen = BTreeSet::new();
        for unit in &category.units {
            for symbol in unit.english_symbols() {
                assert!(
                    seen.insert(symbol),
                    "{symbol} twice in {}",
                    category.identifier
                );
            }
        }
    }
}

#[test]
fn angles_convert_through_pi_and_cancel_it_between_degrees_and_gradians() {
    let units = Units::english();
    let hundred = exactly(Rational::from(100));
    let degrees = converted(&units, &hundred, "gradians", "degrees");
    assert_eq!(degrees.exact(), Some(&Rational::from(90)));
    let gradians = converted(&units, &exactly(Rational::from(90)), "deg", "grad");
    assert_eq!(gradians.exact(), Some(&Rational::from(100)));
    let angle = units::category("angle").unwrap_or_else(|| panic!("the angle category"));
    let same = angle.convert(&exactly(Rational::from(30)), "dms", "degree");
    assert_eq!(
        same.as_ref().and_then(Number::exact),
        Some(&Rational::from(30))
    );
    let half_circle = Number::of_real(pi());
    let straight = converted(&units, &half_circle, "radians", "degrees");
    assert!(close(&straight, &Float::from(180)), "pi radians in degrees");
    let radians = converted(&units, &exactly(Rational::from(180)), "degree", "rad");
    assert!(close(&radians, &pi()), "180 degrees in radians");
    assert_eq!(radians.exact(), None);
}

#[test]
fn a_parsec_is_648000_over_pi_astronomical_units() {
    let units = Units::english();
    let one = exactly(Rational::from(1));
    let astronomical = converted(&units, &one, "pc", "au");
    assert!(
        close(
            &astronomical,
            &Float::from(648_000).quotient(&pi(), DEFAULT_PRECISION)
        ),
        "1 pc in au"
    );
    let metres = converted(&units, &one, "parsec", "m");
    // The porting specification's 3.0856775814913673e16, to a double's
    // precision.
    assert!(
        (metres.to_double() - 3.085_677_581_491_367e16).abs() < 16.0,
        "1 pc in m: {}",
        metres.to_double()
    );
    let back = converted(&units, &astronomical, "au", "parsecs");
    assert!(close(&back, &Float::from(1)), "there and back");
}

#[test]
fn number_bases_convert_by_identifier_as_the_identity() {
    let bases = units::category("numberbase").unwrap_or_else(|| panic!("the number bases"));
    let value = exactly(Rational::fraction(255, 7));
    for from in ["2", "8", "10", "16"] {
        for to in ["2", "8", "10", "16"] {
            let same = bases.convert(&value, from, to);
            assert_eq!(
                same.as_ref().and_then(Number::exact),
                value.exact(),
                "{from} to {to}"
            );
        }
    }
}

#[test]
fn a_value_without_an_exact_rational_converts_by_its_float() {
    let units = Units::english();
    let half = Number::double(DEFAULT_PRECISION, 0.5);
    assert_eq!(half.exact(), None);
    let celsius = converted(&units, &half, "K", "degC");
    assert_eq!(celsius.exact(), None);
    assert!(close(
        &celsius,
        &Float::with_rational(DEFAULT_PRECISION, &Rational::fraction(-27_265, 100))
    ));
}

#[test]
fn a_symbol_of_two_categories_names_no_unit_but_converts_in_the_first_of_both() {
    let units = Units::english();
    assert!(!units.is_defined("pt"));
    assert!(units.unit_by_symbol("pt").is_none());
    assert!(!units.is_defined("Pt"));
    let inches = converted(&units, &exactly(Rational::from(72)), "pt", "in");
    assert_eq!(inches.exact(), Some(&Rational::from(1)));
    let quarts = converted(&units, &exactly(Rational::from(2)), "pt", "qt");
    assert_eq!(quarts.exact(), Some(&Rational::from(1)));
}

#[test]
fn a_symbol_is_found_regardless_of_case_where_no_unit_writes_it_exactly() {
    let units = Units::english();
    let metre = units.unit_by_symbol("M").map(|unit| unit.identifier);
    assert_eq!(metre, Some("meter"));
    assert!(units.is_defined("m"));
    let kilometres = converted(&units, &exactly(Rational::from(1)), "KM", "M");
    assert_eq!(kilometres.exact(), Some(&Rational::from(1000)));
    // Exactly, "kb" is the kilobit and "kB" the kilobyte.
    assert_eq!(
        units.unit_by_symbol("kb").map(|unit| unit.identifier),
        Some("kilobit")
    );
    assert_eq!(
        units.unit_by_symbol("kB").map(|unit| unit.identifier),
        Some("kilobyte")
    );
    // Regardless of case, "mb" is the megabit and the megabyte: neither.
    assert!(!units.is_defined("mb"));
    assert!(!units.is_defined(""));
    assert!(!units.is_defined("furlong"));
}

#[test]
fn a_conversion_names_the_symbol_at_fault() {
    let units = Units::english();
    let one = exactly(Rational::from(1));
    let unknown_source = units.convert(&one, "furlong", "m").expect_err("no furlong");
    assert_eq!(
        unknown_source,
        Error::UnknownUnit {
            symbol: "furlong".to_owned()
        }
    );
    assert_eq!(unknown_source.to_string(), "no unit is written furlong");
    let unknown_target = units
        .convert(&one, "m", "fortnight")
        .expect_err("no fortnight");
    assert_eq!(
        unknown_target,
        Error::UnknownUnit {
            symbol: "fortnight".to_owned()
        }
    );
    let incompatible = units
        .convert(&one, "m", "kg")
        .expect_err("metres are no kilograms");
    assert_eq!(incompatible, Error::Incompatible);
    assert_eq!(
        incompatible.to_string(),
        "the units are of different categories"
    );
}

/// A translation of the metre's and the inch's symbol lists, as a
/// catalogue answers: the other lists untranslated.
fn translated(symbols: &Message) -> String {
    match symbols.identifier {
        "meter,meters,m" => "metre,metres,m,,Metre".to_owned(),
        "inch,inches,in" => "Zoll".to_owned(),
        other => other.to_owned(),
    }
}

#[test]
fn a_translation_adds_its_symbols_beside_the_english_ones() {
    let units = Units::with_translations(translated);
    let metre = units::unit("length", "meter").unwrap_or_else(|| panic!("the metre"));
    assert_eq!(
        units.symbols(metre),
        ["meter", "meters", "m", "metre", "metres", "Metre"]
    );
    let inch = units::unit("length", "inch").unwrap_or_else(|| panic!("the inch"));
    assert_eq!(units.symbols(inch), ["inch", "inches", "in", "Zoll"]);
    let inches = converted(&units, &exactly(Rational::from(1)), "metre", "Zoll");
    assert_eq!(inches.exact(), Some(&Rational::fraction(5000, 127)));
    assert!(units.is_defined("meters"));
    assert!(units.is_defined("zoll"));
    let english = Units::english();
    assert!(!english.is_defined("Zoll"));
    assert_eq!(english.symbols(inch), ["inch", "inches", "in"]);
    let default = Units::default();
    assert_eq!(default.symbols(metre), ["meter", "meters", "m"]);
}

#[test]
fn a_translated_symbol_two_units_write_exactly_names_neither() {
    let units = Units::with_translations(|symbols| match symbols.identifier {
        "kilobyte,kilobytes,kB,KB" => "kb".to_owned(),
        other => other.to_owned(),
    });
    assert!(!units.is_defined("kb"));
    let error = units
        .convert(&exactly(Rational::from(1)), "kb", "B")
        .expect_err("kb is ambiguous");
    assert_eq!(
        error,
        Error::UnknownUnit {
            symbol: "kb".to_owned()
        }
    );
}

#[test]
fn a_unit_not_of_the_table_has_no_symbols() {
    let units = Units::english();
    let mut foreign = units::unit("length", "meter")
        .unwrap_or_else(|| panic!("the metre"))
        .clone();
    foreign.identifier = "cubit";
    assert_eq!(units.symbols(&foreign), Vec::<&str>::new());
}

/// A unit of a category, by the positions of both.
fn unit_at(category: usize, unit: usize) -> &'static units::Unit {
    let category = &units::categories()[category % units::categories().len()];
    &category.units[unit % category.units.len()]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// A conversion there and back gives the value again: exactly where
    /// the conversion was exact, to the precision's last bits otherwise.
    #[test]
    fn conversions_there_and_back_restore_the_value(
        category in 0..13usize,
        from in 0..64usize,
        to in 0..64usize,
        numerator in -1_000_000_000i64..1_000_000_000,
        denominator in 1..1_000_000i64,
    ) {
        let source = unit_at(category, from);
        let target = unit_at(category, to);
        let value = exactly(Rational::fraction(numerator, denominator));
        let there = source.convert(&value, target);
        let back = target.convert(&there, source);
        if there.exact().is_some() {
            prop_assert_eq!(back.exact(), value.exact());
        } else {
            let expected = value.real().rounded(DEFAULT_PRECISION);
            let difference = back
                .real()
                .difference(&expected, DEFAULT_PRECISION)
                .absolute(DEFAULT_PRECISION);
            let bound = expected
                .absolute(DEFAULT_PRECISION)
                .sum(&Float::from(1), DEFAULT_PRECISION)
                .scaled_by_power_of_two(-1900, DEFAULT_PRECISION);
            prop_assert!(difference <= bound);
        }
    }

    /// Any text may be asked for: it names a unit or not, and a conversion
    /// of it succeeds or says why, never panics.
    #[test]
    fn arbitrary_symbols_are_looked_up_without_panicking(symbol in ".{0,12}", other in "[a-zA-Z\u{b0}\u{b2}\u{3bc}]{0,4}") {
        let units = Units::english();
        let defined = units.is_defined(&symbol);
        prop_assert_eq!(defined, units.unit_by_symbol(&symbol).is_some());
        let one = exactly(Rational::from(1));
        match units.convert(&one, &symbol, &other) {
            Ok(_) | Err(Error::Incompatible) => {}
            Err(Error::UnknownUnit { symbol: unknown }) => prop_assert!(unknown == symbol || unknown == other),
        }
        if defined {
            prop_assert!(units.convert(&one, &symbol, &symbol).is_ok());
        }
    }
}
