// SPDX-License-Identifier: GPL-3.0-or-later

//! The functions, variables and constants an expression may name: every
//! built-in function of lib/function-manager.vala evaluated
//! (tests/fixtures/functions/builtin.tsv), the person's functions defined,
//! called, redefined and removed (lib/math-function.vala), the variables'
//! store (lib/math-variables.vala), the constants (lib/equation-parser.vala's
//! `CONSTANT_CATEGORIES`), and the messages the engine can return.

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::constants::{self, CATEGORIES, Definition as ConstantDefinition};
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Effect, Environment, Settings};
use atomos_calculator_model::error::{Error, Kind};
use atomos_calculator_model::functions::user::{Definition, UserFunction, is_name_valid};
use atomos_calculator_model::functions::{Change, Function, Functions, builtin};
use atomos_calculator_model::number::Number;
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_calculator_model::text::{self, Text};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use atomos_gettext::Message;

/// The rows of the built-in functions.
const BUILTIN_ROWS: &str = include_str!("fixtures/functions/builtin.tsv");

/// The precision the rows compute at.
const FUNCTION_PRECISION: u32 = 1000;

/// An expression evaluated with the person's functions and variables.
fn evaluated(
    expression: &str,
    functions: &Functions,
    variables: &Variables,
) -> Result<equation::Evaluation, Error> {
    let units = Units::english();
    let environment = Environment {
        settings: Settings {
            precision: FUNCTION_PRECISION,
            ..Settings::default()
        },
        variables,
        functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    equation::evaluate(
        expression,
        &environment,
        None,
        &mut Budget::new(Limits::interactive()),
    )
}

/// An expression's value written fixed, or its error's kind and text.
fn shown(expression: &str, functions: &Functions, variables: &Variables) -> (String, String) {
    match evaluated(expression, functions, variables) {
        Ok(evaluation) => {
            let serialiser = Serialiser::new(Format::Fixed, 10, 9);
            let written =
                serialiser.write(&evaluation.value, &mut Budget::new(Limits::interactive()));
            (
                written.unwrap_or_else(|error| atomos_error::said(&error)),
                String::new(),
            )
        }
        Err(error) => (atomos_error::said(&error), error.kind.word().to_owned()),
    }
}

/// Defines a function as a person types it, and keeps it.
fn typed_definition(text: &str, functions: &mut Functions) -> Change {
    let evaluation = evaluated(text, functions, &Variables::new())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Some(Effect::Definition(function)) = evaluation.effect else {
        panic!("{text:?} defines a function")
    };
    functions
        .define(function)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn every_built_in_function_evaluates_as_upstream_has_it() {
    let functions = Functions::new();
    let variables = Variables::new();
    let mut failures = Vec::new();
    for line in BUILTIN_ROWS.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 3, "a row of three fields: {line}");
        let (written, kind) = shown(fields[0], &functions, &variables);
        if written != fields[1] || kind != fields[2] {
            failures.push(format!("{}\t{written}\t{kind}", fields[0]));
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
fn every_catalogued_function_is_found_by_its_name() {
    let functions = Functions::new();
    for builtin in builtin::all() {
        assert!(functions.is_defined(builtin.name), "{}", builtin.name);
        assert_eq!(
            builtin::find(builtin.name).map(|found| found.name),
            Some(builtin.name)
        );
        let found = functions
            .get(&builtin.name.to_uppercase())
            .map(|function| function.name().to_owned());
        assert_eq!(
            found.as_deref(),
            Some(builtin.name),
            "upper case is lowered"
        );
    }
    assert_eq!(builtin::CATEGORIES.len(), 6);
    assert_eq!(builtin::all().count(), 51, "45 catalogued and 6 aliases");
    assert!(functions.is_defined("log\u{2081}\u{2086}") && !functions.is_defined("logx"));
    let log = functions.get("log").map(|function| function.arity());
    assert_eq!(log, Some((2, false)));
    let sum = functions.get("sum").map(|function| function.arity());
    assert_eq!(
        sum,
        Some((3, true)),
        "a list ending in an ellipsis takes any number"
    );
}

#[test]
fn a_person_defines_calls_redefines_and_removes_a_function() {
    let mut functions = Functions::new();
    assert_eq!(
        typed_definition("double(t) = 2t @ twice = two @ times", &mut functions),
        Change::Added
    );
    let double = functions.get("double").unwrap_or_else(|| panic!("defined"));
    let Function::User(user) = double else {
        panic!("a user function")
    };
    assert_eq!(
        user.definition().description,
        "twice = two @ times",
        "the description as written"
    );
    assert_eq!(
        user.definition().written(),
        "double(t)=2t@twice = two @ times"
    );
    assert_eq!(double.arity(), (1, false));
    assert_eq!(shown("double(21)", &functions, &Variables::new()).0, "42");
    assert_eq!(
        typed_definition("double(t)=t+t", &mut functions),
        Change::Edited
    );
    assert_eq!(functions.user_functions().count(), 1);
    let completions: Vec<String> = functions
        .completions("DO")
        .iter()
        .map(|function| function.name().to_owned())
        .collect();
    assert_eq!(completions, ["double"]);
    let all: Vec<String> = functions
        .completions("s")
        .iter()
        .map(|function| function.name().to_owned())
        .collect();
    assert!(
        all.starts_with(&["sgn".to_owned(), "sin".to_owned()]),
        "{all:?}"
    );
    assert!(functions.remove("double").is_some());
    assert!(functions.remove("double").is_none());
    assert_eq!(
        shown("double(21)", &functions, &Variables::new()).1,
        "UNKNOWN_FUNCTION"
    );
}

#[test]
fn a_built_in_name_is_never_redefined() {
    let functions = Functions::new();
    let (_, error) = shown("sin(x)=x", &functions, &Variables::new());
    assert_eq!(error, "INVALID");
    let (_, error) = shown("SQRT(x)=x", &functions, &Variables::new());
    assert_eq!(error, "INVALID", "nor in capitals");
    let mut store = Functions::new();
    let body = UserFunction::new(
        Definition::read("Sin(x)=x", 10).unwrap_or_else(|| panic!("a definition")),
        atomos_calculator_model::parser::Tree::default(),
    );
    let refused = store.define(body).err();
    assert_eq!(
        refused
            .map(|refused| atomos_error::said(&refused))
            .as_deref(),
        Some("Sin is a built-in function")
    );
}

#[test]
fn a_definition_with_names_not_of_letters_is_malformed() {
    let functions = Functions::new();
    assert_eq!(
        shown("w2(x)=x", &functions, &Variables::new()).1,
        "UNKNOWN_VARIABLE",
        "a digit ends the name"
    );
    assert_eq!(
        shown("f(x1)=x1", &functions, &Variables::new()).1,
        "INVALID"
    );
    assert_eq!(shown("f(x)=x+", &functions, &Variables::new()).1, "INVALID");
    assert!(is_name_valid("\u{3c0}name") && !is_name_valid("a_b"));
    assert!(Definition::read("no brackets = 1", 10).is_none());
    assert!(Definition::read("f(x)", 10).is_none());
    let bare = Definition::read(" f ( ) = 3 ", 10).unwrap_or_else(|| panic!("a definition"));
    assert!(bare.parameters.is_empty() && bare.expression == "3" && bare.description.is_empty());
}

#[test]
fn a_function_body_names_what_was_defined_when_it_was_written() {
    let mut functions = Functions::new();
    typed_definition("inner(x)=x+1", &mut functions);
    typed_definition("outer(x)=inner(x)\u{d7}2", &mut functions);
    assert_eq!(shown("outer(1)", &functions, &Variables::new()).0, "4");
    functions.remove("inner");
    let (said, error) = shown("outer(1)", &functions, &Variables::new());
    assert_eq!(
        (said.as_str(), error.as_str()),
        (
            "Function \u{201c}inner\u{201d} is not defined",
            "UNKNOWN_FUNCTION"
        )
    );
    let mut variables = Variables::new();
    variables.set("q", Number::integer(64, 10));
    let mut with_variable = Functions::new();
    let evaluation = evaluated("scaled(x)=q\u{d7}x", &with_variable, &variables)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Some(Effect::Definition(function)) = evaluation.effect else {
        panic!("a definition")
    };
    with_variable
        .define(function)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(shown("scaled(3)", &with_variable, &variables).0, "30");
    assert_eq!(
        shown("scaled(3)", &with_variable, &Variables::new()).1,
        "UNKNOWN_VARIABLE"
    );
    variables.set("z", Number::integer(64, 2));
    let evaluation = evaluated("cubed(x)=qz\u{b3}x", &with_variable, &variables)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Some(Effect::Definition(function)) = evaluation.effect else {
        panic!("a definition")
    };
    assert_eq!(
        function.definition().written(),
        "cubed(x)=qz\u{b3}x",
        "a definition without a description is written without the at sign"
    );
    with_variable
        .define(function)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(shown("cubed(1)", &with_variable, &variables).0, "80");
    let mut without_z = Variables::new();
    without_z.set("q", Number::integer(64, 10));
    assert_eq!(
        shown("cubed(1)", &with_variable, &without_z).1,
        "UNKNOWN_VARIABLE",
        "a letter of the product removed since the definition"
    );
}

#[test]
fn assignments_and_definitions_inside_a_body_change_nothing() {
    let mut functions = Functions::new();
    typed_definition("set(x)=y=x", &mut functions);
    typed_definition("make(x)=g(y)=y", &mut functions);
    let evaluation = evaluated("set(4)", &functions, &Variables::new())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(evaluation.effect.is_none());
    assert_eq!(evaluation.value.to_integer(), 4);
    let evaluation = evaluated("make(4)", &functions, &Variables::new())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(evaluation.effect.is_none() && evaluation.value.is_zero());
}

#[test]
fn a_definition_beyond_the_budget_reports_the_budget() {
    let functions = Functions::new();
    let units = Units::english();
    let variables = Variables::new();
    let environment = Environment {
        settings: Settings::default(),
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let mut limits = Limits::interactive();
    limits.input_characters = 4;
    let definition = Definition::read("f(x)=x+x+x", 10).unwrap_or_else(|| panic!("a definition"));
    let error = equation::define(definition, &environment, &mut Budget::new(limits)).err();
    assert_eq!(error.map(|error| error.kind), Some(Kind::ResourceLimit));
    let stored = Definition {
        base: 16,
        ..Definition::read("h(x)=x+A", 10).unwrap_or_else(|| panic!("a definition"))
    };
    let function = equation::define(
        stored,
        &environment,
        &mut Budget::new(Limits::interactive()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut defined = Functions::new();
    defined
        .define(function)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        shown("h(1)", &defined, &Variables::new()).0,
        "11",
        "its numbers are in the base it was written in"
    );
}

#[test]
fn variables_are_set_replaced_removed_and_completed() {
    let mut variables = Variables::new();
    assert_eq!(
        variables.set("speed", Number::integer(64, 3)),
        Change::Added
    );
    assert_eq!(
        variables.set("speed", Number::integer(64, 4)),
        Change::Edited
    );
    variables.set("spin", Number::integer(64, 1));
    variables.set("other", Number::integer(64, 1));
    assert!(variables.contains("speed") && !variables.contains("Speed"));
    assert_eq!(variables.completions("sp"), ["speed", "spin"]);
    assert!(
        variables.completions("").is_empty(),
        "nothing typed, nothing offered"
    );
    assert_eq!(
        variables.remove("spin").map(|value| value.to_integer()),
        Some(1)
    );
    assert!(variables.remove("spin").is_none());
    assert_eq!(
        variables.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        ["other", "speed"]
    );
}

#[test]
fn every_constant_has_its_upstream_value() {
    let precision = FUNCTION_PRECISION;
    let golden = constants::value("\u{3c6}", precision).map(|value| value.to_double());
    assert_eq!(
        golden.map(|value| format!("{value:.12}")).as_deref(),
        Some("1.618033988750")
    );
    assert_eq!(
        constants::value("c\u{2080}", precision).map(|value| value.to_integer()),
        Some(299_792_458)
    );
    let charge = constants::value("\u{435}", precision).map(|value| value.to_double());
    assert_eq!(charge, Some(1.602_176_634e-19));
    assert!(
        constants::is_constant("pi")
            && constants::is_constant("i")
            && !constants::is_constant("e2")
    );
    assert!(
        constants::definition("tau")
            .is_some_and(|definition| definition == ConstantDefinition::Tau)
    );
    let mut count = 0;
    for category in CATEGORIES {
        for constant in category.constants {
            count += 1;
            assert!(
                constants::value(constant.symbol, precision).is_some_and(|value| !value.is_zero())
            );
        }
    }
    assert_eq!(count, 20);
    let messages = constants::messages();
    assert_eq!(messages.len(), 25, "five fields and twenty constants");
}

#[test]
fn every_message_is_listed_once_in_order() {
    let messages = text::messages();
    let mut sorted = messages.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(messages, sorted);
    for wanted in [
        text::MALFORMED_EXPRESSION,
        text::FUNCTION_RECURSION,
        text::FUNCTION_CIRCLE,
        text::ASSIGNMENT_TO_FUNCTION,
        text::MALFORMED_NUMBER,
        text::MODULAR_INVERSE,
        text::OPERAND_TOO_LARGE,
    ] {
        assert!(messages.contains(&wanted), "{}", wanted.identifier);
    }
    assert!(
        messages
            .iter()
            .any(|message| message.identifier == "Sample Standard Deviation")
    );
    assert!(
        messages
            .iter()
            .any(|message| message.identifier == "Golden Ratio")
    );
    assert!(
        messages
            .iter()
            .any(|message| message.context == Some("unit-symbols"))
    );
}

#[test]
fn a_message_is_filled_with_its_arguments_and_number() {
    let one = Text {
        message: text::FUNCTION_ARGUMENT_COUNT,
        count: Some(1),
        arguments: vec!["f".to_owned(), "1".to_owned()],
    };
    assert_eq!(
        one.to_string(),
        "Function \u{201c}f\u{201d} takes 1 argument"
    );
    let two = Text {
        message: text::FUNCTION_ARGUMENT_COUNT,
        count: Some(2),
        arguments: vec!["f".to_owned(), "2".to_owned()],
    };
    assert_eq!(
        two.to_string(),
        "Function \u{201c}f\u{201d} takes 2 arguments"
    );
    assert_eq!(Text::of(text::KEYWORD_IN).to_string(), "in");
    let unfilled = Text::with(Message::new("%s and %s"), &["one"]);
    assert_eq!(
        unfilled.to_string(),
        "one and %s",
        "a placeholder without a value stays"
    );
    let made_now = Message::counted("%d step", "%d steps");
    let counted = Text {
        message: made_now,
        count: Some(3),
        arguments: vec!["3".to_owned()],
    };
    assert_eq!(
        counted.to_string(),
        "3 steps",
        "a message counted at run time"
    );
}

#[test]
fn every_error_kind_has_upstream_s_word() {
    let words = [
        (Kind::Invalid, "INVALID"),
        (Kind::UnknownVariable, "UNKNOWN_VARIABLE"),
        (Kind::UnknownFunction, "UNKNOWN_FUNCTION"),
        (Kind::UnknownConversion, "UNKNOWN_CONVERSION"),
        (Kind::UnknownUnit, "UNKNOWN_UNIT"),
        (Kind::Mathematical, "MP"),
        (Kind::TimedOut, "TIMED_OUT"),
        (Kind::ResourceLimit, "RESOURCE_LIMIT"),
    ];
    for (kind, word) in words {
        assert_eq!(kind.word(), word);
    }
}

#[test]
fn a_stored_infinity_is_refused_wherever_it_is_named() {
    let mut variables = Variables::new();
    variables.set(
        "q",
        Number::of_real(atomos_multiprecision::Float::from(f64::INFINITY).rounded(64)),
    );
    variables.set("z", Number::integer(64, 2));
    for expression in ["q", "q+1", "zq", "q\u{b2}", "zq\u{b2}", "q\u{2070}"] {
        assert_eq!(
            shown(expression, &Functions::new(), &variables),
            ("Overflow error".to_owned(), "MP".to_owned()),
            "{expression}"
        );
    }
}

#[test]
fn a_precision_of_zero_bits_evaluates_at_the_least_one() {
    let functions = Functions::new();
    let variables = Variables::new();
    let units = Units::english();
    let environment = Environment {
        settings: Settings {
            precision: 0,
            ..Settings::default()
        },
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let evaluation = equation::evaluate(
        "1+1",
        &environment,
        None,
        &mut Budget::new(Limits::interactive()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        (evaluation.value.precision(), evaluation.value.to_integer()),
        (1, 2)
    );
}
