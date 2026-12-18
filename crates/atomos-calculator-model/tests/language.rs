// SPDX-License-Identifier: GPL-3.0-or-later

//! The language beyond upstream's test rows: every path of the lexer, the
//! parser and the evaluator that tests/test-equation.vala leaves out, each
//! a row of tests/fixtures/language/rows.tsv whose last field says what it
//! exercises; the expectations follow lib/equation-lexer.vala,
//! lib/equation-parser.vala and lib/function-manager.vala, or the porting
//! specification's section 13 where the port corrects them.

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Effect, Environment, Settings};
use atomos_calculator_model::error::Kind;
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::lexer::TokenKind;
use atomos_calculator_model::number::{AngleUnit, Number, RandomStream};
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;

/// The rows.
const LANGUAGE_ROWS: &str = include_str!("fixtures/language/rows.tsv");

/// The precision the rows compute at.
const LANGUAGE_PRECISION: u32 = 1000;

/// The variables every row sees.
fn language_variables() -> Variables {
    let mut variables = Variables::new();
    variables.set("x", Number::integer(LANGUAGE_PRECISION, 2));
    variables.set("y", Number::integer(LANGUAGE_PRECISION, 3));
    variables
}

/// An expression's outcome: its value written, or its error's kind and
/// what it says, and the characters it is reported over.
fn language_outcome(
    expression: &str,
    settings: Settings,
    functions: &Functions,
) -> (String, String) {
    let variables = language_variables();
    let units = Units::english();
    let answer = Number::integer(LANGUAGE_PRECISION, 5);
    let environment = Environment {
        settings,
        variables: &variables,
        functions,
        units: &units,
        answer: Some(&answer),
        keywords: ENGLISH_KEYWORDS,
    };
    let mut stream = RandomStream::seeded(7);
    let mut budget = Budget::new(Limits::interactive());
    match equation::evaluate(expression, &environment, Some(&mut stream), &mut budget) {
        Ok(evaluation) => {
            let mut serialiser = Serialiser::new(Format::Fixed, settings.base, 9);
            serialiser.representation_base = evaluation.representation_base;
            let written = serialiser.write(&evaluation.value, &mut budget);
            (
                written.unwrap_or_else(|error| atomos_journal::said(&error)),
                String::new(),
            )
        }
        Err(error) => {
            let span = error.span.as_ref().map_or_else(String::new, |span| {
                format!(" at {}..{}", span.start, span.end)
            });
            (
                atomos_journal::said(&error),
                format!("{}{span}", error.kind.word()),
            )
        }
    }
}

#[test]
fn every_path_of_the_language_comes_out_as_upstream_has_it() {
    let functions = Functions::new();
    let mut failures = Vec::new();
    for line in LANGUAGE_ROWS.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 7, "a row of seven fields: {line}");
        let angle = match fields[3] {
            "radians" => AngleUnit::Radians,
            "gradians" => AngleUnit::Gradians,
            _ => AngleUnit::Degrees,
        };
        let settings = Settings {
            base: fields[1]
                .parse()
                .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error))),
            word_size: fields[2]
                .parse()
                .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error))),
            angle,
            precision: LANGUAGE_PRECISION,
        };
        let (written, kind) = language_outcome(fields[0], settings, &functions);
        if written != fields[4] || kind != fields[5] {
            failures.push(format!(
                "{}\t{}\t{}\t{}\t{written}\t{kind}\t{}",
                fields[0], fields[1], fields[2], fields[3], fields[6]
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} rows differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn rand_draws_a_fresh_number_below_one_each_time() {
    let variables = language_variables();
    let units = Units::english();
    let functions = Functions::new();
    let environment = Environment {
        settings: Settings {
            precision: 64,
            ..Settings::default()
        },
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let mut stream = RandomStream::seeded(11);
    let mut draw = || {
        let evaluation = equation::evaluate(
            "RAND",
            &environment,
            Some(&mut stream),
            &mut Budget::new(Limits::interactive()),
        );
        evaluation.map_or(-1.0, |evaluation| evaluation.value.to_double())
    };
    let (first, second) = (draw(), draw());
    assert!((0.0..1.0).contains(&first) && (0.0..1.0).contains(&second));
    assert!((first - second).abs() > f64::EPSILON, "two draws differ");
    let without = equation::evaluate(
        "rand",
        &environment,
        None,
        &mut Budget::new(Limits::interactive()),
    );
    assert_eq!(
        without.err().map(|error| error.kind),
        Some(Kind::UnknownVariable),
        "no stream, no rand"
    );
    let without_answer = equation::evaluate(
        "_",
        &environment,
        None,
        &mut Budget::new(Limits::interactive()),
    );
    assert_eq!(
        without_answer.err().map(|error| error.kind),
        Some(Kind::UnknownVariable),
        "no answer, no _"
    );
}

#[test]
fn an_assignment_comes_back_as_its_effect() {
    let variables = language_variables();
    let units = Units::english();
    let functions = Functions::new();
    let environment = Environment {
        settings: Settings::default(),
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let evaluation = equation::evaluate(
        "z = 4\u{d7}x",
        &environment,
        None,
        &mut Budget::new(Limits::interactive()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let Some(Effect::Assignment { name, value }) = evaluation.effect else {
        panic!("an assignment")
    };
    assert_eq!((name.as_str(), value.to_integer()), ("z", 8));
    assert!(
        evaluation.last_operation.is_none(),
        "an assignment repeats nothing"
    );
    let evaluation = equation::evaluate(
        "7\u{d7}3",
        &environment,
        None,
        &mut Budget::new(Limits::interactive()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let last = evaluation
        .last_operation
        .map(|last| (last.operator, last.operand.to_integer()));
    assert_eq!(last, Some(("\u{d7}".to_owned(), 3)));
    let implied = equation::evaluate(
        "2x",
        &environment,
        None,
        &mut Budget::new(Limits::interactive()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(
        implied.last_operation.is_none(),
        "an implied product is not repeated"
    );
}

#[test]
fn the_tokens_of_an_expression_are_given_to_the_editor() {
    let variables = language_variables();
    let units = Units::english();
    let functions = Functions::new();
    let environment = Environment {
        settings: Settings::default(),
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: &["in", "to", "nach"],
    };
    let lexed = equation::tokens(
        "sin x + 1 m nach cm",
        &environment,
        &mut Budget::new(Limits::interactive()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let kinds: Vec<TokenKind> = lexed.tokens.iter().map(|token| token.kind).collect();
    assert_eq!(
        kinds,
        [
            TokenKind::Function,
            TokenKind::Variable,
            TokenKind::Add,
            TokenKind::Number,
            TokenKind::Unit,
            TokenKind::In,
            TokenKind::Unit,
            TokenKind::End
        ]
    );
    assert!(lexed.failures.iter().all(Option::is_none));
    let mut limits = Limits::interactive();
    limits.input_characters = 3;
    assert!(equation::tokens("1+2+3", &environment, &mut Budget::new(limits)).is_err());
}
