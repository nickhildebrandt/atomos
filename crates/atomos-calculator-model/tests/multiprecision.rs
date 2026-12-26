// SPDX-License-Identifier: GPL-3.0-or-later

//! The engine's numbers held to a golden, bit for bit: each row of
//! tests/fixtures/multiprecision/expressions.tsv -- one in twelve of
//! measurement 0119's differential set, which its make-fixtures.py makes
//! again -- evaluated in its base, angle unit and precision, with `x` 2 and
//! `y` 7/3, and its result written as tests/golden/multiprecision/results.tsv
//! holds it: the result's precision, each part's exact hexadecimal text,
//! the exact value and whether it is finite, or the error's kind. The golden
//! was first written by `rug` 1.28.1 at commit 7a9593374, before decision
//! 0131 adopted it, so the rows say the adoption changed no result. Since
//! then, the zero imaginary parts rug wrote negative are written positive,
//! as a number holds a real's (`Number::of_complex`); no other part
//! changed. A part is compared as the float its text reads back to at the
//! result's precision, its sign and a NaN included, whichever library wrote
//! it.
//!
//! A change that is meant is written with
//! `ATOMOS_BLESS=1 cargo test -p atomos-calculator-model --test multiprecision`.

use std::path::{Path, PathBuf};

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Environment, Settings};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::{AngleUnit, Number};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use atomos_multiprecision::Float;
use atomos_testkit::golden::Judged;

/// The expressions, four fields a row: base, angle unit, precision,
/// expression.
const EXPRESSIONS: &str = include_str!("fixtures/multiprecision/expressions.tsv");

/// The golden's header, which the text made begins with.
const HEADER: &str = "\
# The results of tests/fixtures/multiprecision/expressions.tsv, a row each: the expression's
# four fields, then `ok`, the result's precision, its real and its imaginary part in exact
# hexadecimal, its exact value or `-`, whether it is finite -- or `error` and the error's kind.
# First written by rug 1.28.1 at commit 7a9593374, before decision 0131; tests/multiprecision.rs.
";

/// The golden's path.
fn golden() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/multiprecision/results.tsv")
}

/// A table's lines but its comments.
fn uncommented(table: &str) -> impl Iterator<Item = &str> {
    table.lines().filter(|line| !line.starts_with('#'))
}

/// The result of one row of the expressions, as the golden writes it.
fn result_of(row: &str, units: &Units, functions: &Functions) -> String {
    let fields: Vec<&str> = row.split('\t').collect();
    assert_eq!(fields.len(), 4, "a row of four fields: {row}");
    let settings = Settings {
        base: fields[0]
            .parse()
            .unwrap_or_else(|_| panic!("a base: {row}")),
        word_size: 64,
        angle: match fields[1] {
            "radians" => AngleUnit::Radians,
            "gradians" => AngleUnit::Gradians,
            _ => AngleUnit::Degrees,
        },
        precision: fields[2]
            .parse()
            .unwrap_or_else(|_| panic!("a precision: {row}")),
    };
    let mut variables = Variables::new();
    variables.set("x", Number::integer(settings.precision, 2));
    variables.set("y", Number::fraction(settings.precision, 7, 3));
    let environment = Environment {
        settings,
        variables: &variables,
        functions,
        units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let mut budget = Budget::new(Limits::interactive());
    match equation::evaluate(fields[3], &environment, None, &mut budget) {
        Ok(evaluation) => {
            let value = &evaluation.value;
            let exact = value
                .exact()
                .map_or_else(|| "-".to_owned(), ToString::to_string);
            format!(
                "ok\t{}\t{}\t{}\t{exact}\t{}",
                value.precision(),
                value.real().to_hexadecimal(),
                value.imaginary().to_hexadecimal(),
                value.is_finite()
            )
        }
        Err(error) => format!("error\t{}", error.kind.word()),
    }
}

/// Whether two texts of a part write the same float at `precision`: read
/// back exactly, then written as this crate writes it.
fn same_part(found: &str, expected: &str, precision: u32) -> bool {
    match (
        Float::read(found, precision),
        Float::read(expected, precision),
    ) {
        (Ok(found), Ok(expected)) => found.to_hexadecimal() == expected.to_hexadecimal(),
        _ => false,
    }
}

/// Whether a result is the golden's: the same fields, each part the same
/// float.
fn same_result(found: &str, expected: &str) -> bool {
    let found: Vec<&str> = found.split('\t').collect();
    let expected: Vec<&str> = expected.split('\t').collect();
    match (found.as_slice(), expected.as_slice()) {
        (
            ["ok", precision, real, imaginary, exact, finite],
            [
                "ok",
                expected_precision,
                expected_real,
                expected_imaginary,
                expected_exact,
                expected_finite,
            ],
        ) => {
            let Ok(bits) = precision.parse() else {
                return false;
            };
            precision == expected_precision
                && same_part(real, expected_real, bits)
                && same_part(imaginary, expected_imaginary, bits)
                && exact == expected_exact
                && finite == expected_finite
        }
        _ => found == expected,
    }
}

/// How the golden `kept` holds `made`, each expression's row and its
/// result, where its bytes are not the text `made` writes: alike where it
/// has a row for each expression and each row's result is the same, each
/// part the same float; otherwise the rows that differ.
fn judged(made: &[(&str, String)], kept: &[u8]) -> Option<Judged> {
    let kept = std::str::from_utf8(kept).ok()?;
    let kept: Vec<&str> = uncommented(kept).collect();
    if kept.len() != made.len() {
        return Some(Judged::Differs(format!(
            "the golden has {} rows, and there are {} expressions: a golden row for each \
             expression",
            kept.len(),
            made.len()
        )));
    }
    let mut failures = Vec::new();
    for ((row, result), golden_row) in made.iter().zip(&kept) {
        let expected = golden_row
            .strip_prefix(row)
            .and_then(|rest| rest.strip_prefix('\t'));
        match expected {
            Some(expected) if same_result(result, expected) => {}
            Some(expected) => {
                failures.push(format!("{row}\n  found    {result}\n  expected {expected}"));
            }
            None => failures.push(format!(
                "the golden's row is not the expression's: {golden_row}"
            )),
        }
    }
    if failures.is_empty() {
        return Some(Judged::Alike(
            "its comments, or the text of a part that reads back to the same float".to_owned(),
        ));
    }
    Some(Judged::Differs(format!(
        "{} of {} rows differ from the golden:\n{}",
        failures.len(),
        made.len(),
        failures
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    )))
}

#[test]
fn every_sampled_expression_gives_the_golden_result_to_the_bit() {
    let units = Units::english();
    let functions = Functions::new();
    let made: Vec<(&str, String)> = uncommented(EXPRESSIONS)
        .map(|row| (row, result_of(row, &units, &functions)))
        .collect();
    let mut text = HEADER.to_owned();
    for (row, result) in &made {
        for part in [row, "\t", result, "\n"] {
            text.push_str(part);
        }
    }
    atomos_testkit::golden::held_by(golden(), text, |kept| judged(&made, kept));
}

#[test]
fn a_part_is_compared_as_the_float_its_text_reads_to() {
    // MPFR's digits and rug's spelling of the same float are the same.
    assert!(same_part("1.8@1", "1.80000@1", 53));
    assert!(same_part("-@inf@", "-@Inf@", 53));
    assert!(same_part("@nan@", "@NaN@", 53));
    // The sign of a zero is a difference; so is the last bit.
    assert!(!same_part("0", "-0", 53));
    assert!(!same_part("1.0000000000001@0", "1.0000000000000@0", 53));
    assert!(!same_part("1", "not a number", 53));
}

#[test]
fn a_result_differs_in_any_field_but_a_part_s_spelling() {
    let golden = "ok\t53\t1.8@1\t0\t24\ttrue";
    assert!(same_result("ok\t53\t1.80@1\t0\t24\ttrue", golden));
    assert!(!same_result("ok\t64\t1.8@1\t0\t24\ttrue", golden));
    assert!(!same_result("ok\t53\t1.8@1\t-0\t24\ttrue", golden));
    assert!(!same_result("ok\t53\t1.8@1\t0\t-\ttrue", golden));
    assert!(!same_result("ok\t53\t1.8@1\t0\t24\tfalse", golden));
    assert!(!same_result("ok\tmany\t1.8@1\t0\t24\ttrue", golden));
    assert!(same_result("error\tdomain", "error\tdomain"));
    assert!(!same_result("error\tdomain", golden));
}
