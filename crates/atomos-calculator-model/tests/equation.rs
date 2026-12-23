// SPDX-License-Identifier: GPL-3.0-or-later

//! GNOME Calculator 51.1's tests/test-equation.vala, row by row: each
//! expression evaluated in its block's settings and written fixed with nine
//! trailing digits (or automatic), or failing with the error kind upstream
//! expects. The rows are in tests/fixtures/equation/rows.tsv, with the
//! upstream line of each; a row whose expectation this port changes says why
//! in its last column.

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Effect, Environment, Settings};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::{AngleUnit, Number};
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;

/// The rows of test-equation.vala.
const ROWS: &str = include_str!("fixtures/equation/rows.tsv");

/// The precision upstream's tests compute at: `Number.precision`'s default,
/// which only the program raises.
const TEST_PRECISION: u32 = 1000;

/// One row of the fixture.
struct Row<'a> {
    line: &'a str,
    settings: Settings,
    variables: bool,
    kind: &'a str,
    expression: &'a str,
    expected: &'a str,
    error: &'a str,
}

/// The fixture's rows, its comments left out.
fn equation_rows() -> Vec<Row<'static>> {
    ROWS.lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), 11, "a row of eleven fields: {line}");
            let angle = match fields[3] {
                "radians" => AngleUnit::Radians,
                "gradians" => AngleUnit::Gradians,
                _ => AngleUnit::Degrees,
            };
            let settings = Settings {
                base: fields[1]
                    .parse()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                word_size: fields[2]
                    .parse()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                angle,
                precision: TEST_PRECISION,
            };
            Row {
                line: fields[0],
                settings,
                variables: fields[4] == "yes",
                kind: fields[6],
                expression: fields[7],
                expected: fields[8],
                error: fields[9],
            }
        })
        .collect()
}

/// What a row came to: the written value, or the error's kind and text.
fn outcome_of(row: &Row<'_>, functions: &mut Functions, units: &Units) -> String {
    let mut variables = Variables::new();
    if row.variables {
        variables.set("x", Number::integer(TEST_PRECISION, 2));
        variables.set("y", Number::integer(TEST_PRECISION, 3));
    }
    let environment = Environment {
        settings: row.settings,
        variables: &variables,
        functions,
        units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let mut budget = Budget::new(Limits::interactive());
    match equation::evaluate(row.expression, &environment, None, &mut budget) {
        Ok(evaluation) => {
            let format = if row.kind == "automatic" {
                Format::Automatic
            } else {
                Format::Fixed
            };
            let mut serialiser = Serialiser::new(format, row.settings.base, 9);
            serialiser.representation_base = evaluation.representation_base;
            serialiser.limit_fixed = false;
            let written = serialiser.write(&evaluation.value, &mut budget);
            if let Some(Effect::Definition(function)) = evaluation.effect {
                functions
                    .define(function)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
            written.unwrap_or_else(|error| format!("unwritable: {}", atomos_error::said(&error)))
        }
        Err(error) => format!("{} {}", error.kind.word(), atomos_error::said(&error)),
    }
}

#[test]
fn every_row_of_upstream_test_equation_comes_out_as_upstream_expects() {
    let units = Units::english();
    let mut functions = Functions::new();
    let mut failures = Vec::new();
    let mut count = 0;
    for row in equation_rows() {
        if row.kind == "delete" {
            functions.remove(row.expression);
            continue;
        }
        count += 1;
        let found = outcome_of(&row, &mut functions, &units);
        let passed = if row.error.is_empty() {
            found == row.expected
        } else {
            found.split(' ').next() == Some(row.error)
        };
        if !passed {
            let expected = if row.error.is_empty() {
                row.expected
            } else {
                row.error
            };
            failures.push(format!(
                "line {}: {:?} gave {found:?}, expected {expected:?}",
                row.line, row.expression
            ));
        }
    }
    assert_eq!(
        count, 792,
        "the fixture holds every row of test-equation.vala"
    );
    assert!(
        failures.is_empty(),
        "{} of {count} rows failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The rows carried over from the `GCalc` tests.
const GCALC_ROWS: &str = include_str!("fixtures/gcalc/rows.tsv");

#[test]
fn every_row_carried_over_from_the_gcalc_tests_comes_out_as_expected() {
    let units = Units::english();
    let functions = Functions::new();
    let mut scripts: std::collections::BTreeMap<&str, Variables> =
        std::collections::BTreeMap::new();
    let mut failures = Vec::new();
    let mut count = 0;
    for line in GCALC_ROWS.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 6, "a row of six fields: {line}");
        let (script, expression, expected, kind) = (fields[2], fields[3], fields[4], fields[5]);
        let variables = scripts.entry(script).or_default();
        let settings = Settings {
            precision: TEST_PRECISION,
            ..Settings::default()
        };
        let environment = Environment {
            settings,
            variables,
            functions: &functions,
            units: &units,
            answer: None,
            keywords: ENGLISH_KEYWORDS,
        };
        let mut budget = Budget::new(Limits::interactive());
        let found = match equation::evaluate(expression, &environment, None, &mut budget) {
            Ok(evaluation) => {
                let mut serialiser = Serialiser::new(Format::Fixed, 10, 9);
                serialiser.limit_fixed = false;
                let written = serialiser.write(&evaluation.value, &mut budget);
                if script != "-"
                    && let Some(Effect::Assignment { name, value }) = evaluation.effect
                {
                    variables.set(&name, value);
                }
                written
                    .unwrap_or_else(|error| format!("unwritable: {}", atomos_error::said(&error)))
            }
            Err(error) => format!("{} {}", error.kind.word(), atomos_error::said(&error)),
        };
        count += 1;
        let passed = if kind.is_empty() {
            found == expected
        } else {
            found.split(' ').next() == Some(kind)
        };
        if !passed {
            failures.push(format!(
                "{}:{}: {expression:?} gave {found:?}, expected {expected:?} {kind}",
                fields[0], fields[1]
            ));
        }
    }
    assert_eq!(count, 75, "the fixture holds every carried-over row");
    assert!(
        failures.is_empty(),
        "{} rows failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// A failure is spanned over its operands as they are written: a postfix
/// operator's operand stands before it. The fuzz target
/// `evaluate_expression` found `71/0%%` failing over 5..4, its seed
/// `postfix_operand` (fuzz/corpus); the router's campaigns of it found
/// `0/0%%\u{2212}20%\u{d7}K` in decimal with words of eight bits, kept here
/// as CONTRIBUTING §1 keeps a text in UTF-8 with letters beyond ASCII out
/// of the corpus.
#[test]
fn a_failure_is_spanned_over_its_operands_as_written() {
    let units = Units::english();
    let functions = Functions::new();
    let variables = Variables::new();
    let decimal = Settings {
        precision: TEST_PRECISION,
        ..Settings::default()
    };
    let octal = Settings {
        base: 8,
        word_size: 8,
        ..decimal
    };
    for (settings, expression, expected) in [
        (decimal, "1/0%", 2..4),
        (decimal, "71/0%%", 3..6),
        // An implicit multiplication is a node of no token of its own.
        (decimal, "1/(2\u{3c0}\u{2212}2\u{3c0})", 3..8),
        (octal, "71/0%%\u{2212}210\u{d7}7", 3..6),
        (
            Settings {
                word_size: 8,
                ..decimal
            },
            "0/0%%\u{2212}20%\u{d7}K",
            2..5,
        ),
    ] {
        let environment = Environment {
            settings,
            variables: &variables,
            functions: &functions,
            units: &units,
            answer: None,
            keywords: ENGLISH_KEYWORDS,
        };
        let mut budget = Budget::new(Limits::interactive());
        let span = equation::evaluate(expression, &environment, None, &mut budget)
            .err()
            .and_then(|error| error.span);
        assert_eq!(span, Some(expected), "{expression}");
    }
}
