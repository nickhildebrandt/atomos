// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's search answered by the Calculator's engine as the answers
//! helper answers it (`answers::answered`: the search's limits, the
//! default settings, English units and keywords, the automatic format),
//! held to the engine's three tables of rows, each row the search's
//! settings meet -- base ten, angles in degrees, 64-bit words, no variable,
//! no last answer and no random stream -- asked as a question and answered
//! with the row's value, or none with the row's kind of error:
//!
//! - GNOME Calculator 51.1's tests/test-equation.vala, the conversions and
//!   the constants (tests/fixtures/equation/rows.tsv, `tests/equation.rs`'s);
//! - every built-in function of lib/function-manager.vala
//!   (tests/fixtures/functions/builtin.tsv, `tests/functions.rs`'s);
//! - the language's paths beyond upstream's rows
//!   (tests/fixtures/language/rows.tsv, `tests/language.rs`'s).
//!
//! The two later tables write a value fixed, with nine trailing digits; the
//! search writes it in the automatic format, which is the fixed text where
//! that has twelve integer digits at most and is not zero, and scientific
//! otherwise (`Serialiser::automatic`, upstream's `cast_to_string`). A row
//! whose fixed text is zero -- which a value below the ninth digit is
//! written as too, and which the automatic format writes in scientific --
//! or longer than twelve integer digits says nothing of what the search
//! shows, and is left out.

use std::time::Instant;

use atomos_calculator_model::answers::answer::Answer;
use atomos_calculator_model::answers::answered;
use atomos_calculator_model::answers::question::Question;
use atomos_calculator_model::error::Kind;
use atomos_testkit::timeout::Timeout;

/// The rows of test-equation.vala.
const ROWS: &str = include_str!("fixtures/equation/rows.tsv");

/// The rows of the built-in functions.
const BUILTIN: &str = include_str!("fixtures/functions/builtin.tsv");

/// The rows of the language's paths.
const LANGUAGE: &str = include_str!("fixtures/language/rows.tsv");

/// The integer digits the automatic format writes a decimal value fixed
/// with at most (`Serialiser::new`'s `leading_digits`).
const AUTOMATIC_LEADING_DIGITS: usize = 12;

/// The digits a number of a language row is written with from which on the
/// row tests a bound of the window's evaluation rather than a path of the
/// language: six, past the search's bound of a power's exponent
/// (`Limits::search().power_exponent`, 100 000), so that the search refuses
/// what the window answers.
const BOUND_DIGITS: usize = 6;

/// The operators written as words that begin with a letter of a variable
/// of the language table's own (`x`, `y`): words of the language, no
/// product of letters.
const WORD_OPERATORS: [&str; 3] = ["xor", "xnor", "nxor"];

/// The error kind `word` names, as the rows write it (`Kind::word`), the
/// span after it set aside.
fn row_kind(word: &str, row: &str) -> Kind {
    let word = word.split(' ').next().unwrap_or_default();
    Kind::ALL
        .into_iter()
        .find(|kind| kind.word() == word)
        .unwrap_or_else(|| panic!("{row}: no kind {word}"))
}

/// The search's answer to `expression`, an answer's time to spare.
fn searched(expression: &str, row: &str) -> Answer {
    let question = Question::new(expression, '.')
        .unwrap_or_else(|why| panic!("{row}: {}", atomos_error::said(&why)));
    answered(&question, Instant::now() + Timeout::Answer.duration())
}

/// The integer digits of the longer part of `fixed`, a value written fixed
/// (a complex value has two parts).
fn integer_digits(fixed: &str) -> usize {
    fixed
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .map(|number| number.split('.').next().unwrap_or_default().len())
        .max()
        .unwrap_or_default()
}

/// What the search answers for a row whose value is written `fixed` with
/// nine trailing digits, or whose error is of the kind `error`: none where
/// the row says nothing of the automatic format (the module's rule).
fn wanted_of_fixed(expression: &str, fixed: &str, error: &str, row: &str) -> Option<Answer> {
    if !error.is_empty() {
        return Some(Answer::None(row_kind(error, row)));
    }
    if fixed == "0" || integer_digits(fixed) > AUTOMATIC_LEADING_DIGITS {
        return None;
    }
    let bare: String = expression.chars().filter(|c| !c.is_whitespace()).collect();
    Some(if bare == fixed {
        Answer::Echo
    } else {
        Answer::Value(fixed.to_owned())
    })
}

/// Whether `expression` reads what the language table's environment holds
/// and the search's has not: a variable of its own -- `x`, `y`, or a
/// product of letters led by one -- the last answer, `_`, or the random
/// stream, `rand`.
fn reads_the_table_s_environment(expression: &str) -> bool {
    expression.contains('_')
        || expression
            .split(|c: char| !c.is_ascii_alphabetic())
            .filter(|name| !name.is_empty())
            .any(|name| {
                name.eq_ignore_ascii_case("rand")
                    || (name.starts_with(['x', 'y']) && !WORD_OPERATORS.contains(&name))
            })
}

/// Whether `expression` writes a number of [`BOUND_DIGITS`] or more, in
/// digits, superscripts or subscripts.
fn writes_a_bound(expression: &str) -> bool {
    let mut run = 0;
    expression.chars().any(|c| {
        run = if c.is_numeric() { run + 1 } else { 0 };
        run >= BOUND_DIGITS
    })
}

/// Verifies: R21.6. Technique: partition (every row of upstream's table in
/// the search's settings: each unit pair, the constants, an unknown name,
/// a symbol that does not parse). Oracle: specification (GNOME Calculator
/// 51.1's tests/test-equation.vala, row by row).
#[test]
fn the_search_answers_every_row_of_upstream_s_table_in_its_settings_as_upstream_expects() {
    let mut failures = Vec::new();
    let mut count = 0;
    for line in ROWS.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        assert!(fields.len() >= 10, "a row of ten fields or more: {line}");
        let (base, angle, variables, kind) = (fields[1], fields[3], fields[4], fields[6]);
        if base != "10" || angle != "degrees" || variables != "no" || kind != "fixed" {
            continue;
        }
        let (number, expression, expected, refusal) = (fields[0], fields[7], fields[8], fields[9]);
        count += 1;
        let row = format!("line {number}");
        let found = searched(expression, &row);
        let wanted = if refusal.is_empty() {
            Answer::Value(expected.to_owned())
        } else {
            Answer::None(row_kind(refusal, &row))
        };
        if found != wanted {
            failures.push(format!(
                "{row}: {expression:?} answered {found:?}, upstream {wanted:?}"
            ));
        }
    }
    assert_eq!(count, 45, "the rows in the search's settings");
    assert!(
        failures.is_empty(),
        "{} of {count} rows:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Verifies: R21.6. Technique: partition (every built-in function, each
/// with a value and with each of its errors; the rows the automatic format
/// writes as the fixed one -- left out: a fixed zero, and integers past
/// twelve digits, `twos` and `bswap` of one). Oracle: specification (GNOME
/// Calculator 51.1's lib/function-manager.vala and lib/math-function.vala,
/// as tests/fixtures/functions/builtin.tsv writes them; the automatic
/// format's rule, upstream's `cast_to_string`).
#[test]
fn the_search_answers_every_built_in_function_row_in_its_settings_as_upstream_expects() {
    let mut failures = Vec::new();
    let mut count = 0;
    for line in BUILTIN.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 3, "a row of three fields: {line}");
        let (expression, expected, error) = (fields[0], fields[1], fields[2]);
        let Some(wanted) = wanted_of_fixed(expression, expected, error, line) else {
            continue;
        };
        count += 1;
        let found = searched(expression, line);
        if found != wanted {
            failures.push(format!(
                "{expression:?} answered {found:?}, the table {wanted:?}"
            ));
        }
    }
    assert_eq!(count, 59, "the rows the search's settings meet");
    assert!(
        failures.is_empty(),
        "{} of {count} rows:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Verifies: R21.6. Technique: partition (every path of the language in
/// decimal, degrees and 64-bit words -- roots, shifts, modular powers,
/// superscripts, calls and their arguments, conversions, angles in degrees,
/// minutes and seconds, brackets, percentages, malformed input, the
/// operands past the search's integer bits -- left out: the rows that read
/// the table's own variables, last answer or random stream, the rows of a
/// number of six digits or more, which test the window's bounds past the
/// search's, and the fixed values the automatic format writes otherwise).
/// Oracle: specification (lib/equation-lexer.vala, lib/equation-parser.vala
/// and the porting specification's section 13, as
/// tests/fixtures/language/rows.tsv writes them; the search's integer bits,
/// 1024, below the window's 8192, so that an operand too large for the
/// window is too large for the search).
#[test]
fn the_search_answers_every_language_row_in_its_settings_as_the_table_expects() {
    let mut failures = Vec::new();
    let mut count = 0;
    for line in LANGUAGE.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 7, "a row of seven fields: {line}");
        let (expression, base, word_size, angle, expected, error) = (
            fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
        );
        if base != "10"
            || word_size != "64"
            || angle != "degrees"
            || reads_the_table_s_environment(expression)
            || writes_a_bound(expression)
        {
            continue;
        }
        let Some(wanted) = wanted_of_fixed(expression, expected, error, line) else {
            continue;
        };
        count += 1;
        let found = searched(expression, line);
        if found != wanted {
            failures.push(format!(
                "{expression:?} answered {found:?}, the table {wanted:?}"
            ));
        }
    }
    assert_eq!(count, 74, "the rows the search's settings meet");
    assert!(
        failures.is_empty(),
        "{} of {count} rows:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Verifies: R21.6. Technique: partition (each rule that leaves a row out,
/// and a row each rule keeps). Oracle: specification (the module's rules).
#[test]
fn the_rows_the_search_s_settings_meet_are_told_by_the_module_s_rules() {
    assert_eq!(integer_digits("3\u{2212}4i"), 1);
    assert_eq!(integer_digits("1.508333333"), 1);
    assert_eq!(integer_digits("18446744073709551615"), 20);
    assert_eq!(wanted_of_fixed("cos(90)", "0", "", "row"), None);
    assert_eq!(
        wanted_of_fixed("twos(1)", "18446744073709551615", "", "row"),
        None
    );
    assert_eq!(wanted_of_fixed("1.5", "1.5", "", "row"), Some(Answer::Echo));
    assert_eq!(
        wanted_of_fixed("log(0)", "Logarithm of zero is undefined", "MP", "row"),
        Some(Answer::None(Kind::Mathematical))
    );
    assert_eq!(
        wanted_of_fixed("sin(;)", "Malformed expression", "INVALID at 4..5", "row"),
        Some(Answer::None(Kind::Invalid))
    );
    assert!(reads_the_table_s_environment("_+1"));
    assert!(reads_the_table_s_environment("xq\u{b2}"));
    assert!(reads_the_table_s_environment("rand\u{d7}0"));
    assert!(!reads_the_table_s_environment("2^9000 xor 1"));
    assert!(!reads_the_table_s_environment("modexp(2;10;7)"));
    assert!(writes_a_bound("sin(2^(30000000.5))"));
    assert!(writes_a_bound(
        "2\u{2079}\u{2079}\u{2079}\u{2079}\u{2079}\u{2079}"
    ));
    assert!(!writes_a_bound("2^9000 xor 1"));
}
