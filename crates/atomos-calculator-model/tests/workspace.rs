// SPDX-License-Identifier: GPL-3.0-or-later

//! A workspace's scope and views (roadmap M12.53, M12.54): one scope of
//! variables and functions, definitions that wait until what they call is
//! defined, a definition that would call itself refused with its chain of
//! calls, and the views with their words, groups and widths.

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Effect, Settings};
use atomos_calculator_model::error::Kind;
use atomos_calculator_model::functions::Function;
use atomos_calculator_model::functions::user::{Definition, UserFunction};
use atomos_calculator_model::number::Number;
use atomos_calculator_model::text;
use atomos_calculator_model::units::Units;
use atomos_calculator_model::workspace::scope::{MOST_FUNCTIONS, Reading, Scope};
use atomos_calculator_model::workspace::view::{Group, View};
use proptest::prelude::*;

/// The precision the tests compute at.
const PRECISION: u32 = 256;

/// A reading of definitions in English, decimal.
fn with_reading<T>(act: impl FnOnce(&Reading<'_>) -> T) -> T {
    let units = Units::english();
    act(&Reading {
        settings: Settings {
            precision: PRECISION,
            ..Settings::default()
        },
        units: &units,
        keywords: ENGLISH_KEYWORDS,
    })
}

/// A definition as a person writes it, `name(a;b)=expression`.
fn definition_written(text: &str) -> Definition {
    Definition::read(text, 10).unwrap_or_else(|| panic!("{text:?} is a definition"))
}

/// The function a definition makes in the scope, or why it makes none.
fn function_of(scope: &Scope, reading: &Reading<'_>, text: &str) -> UserFunction {
    let environment = scope.environment(reading, None);
    equation::define(
        definition_written(text),
        &environment,
        &mut Budget::new(Limits::interactive()),
    )
    .unwrap_or_else(|error| panic!("{text:?}: {}", atomos_error::said(&error)))
}

/// Defines a function in the scope, as a person types it.
fn define(scope: &mut Scope, reading: &Reading<'_>, text: &str) -> Result<(), String> {
    let function = function_of(scope, reading, text);
    scope
        .define(function, reading)
        .map_err(|error| atomos_error::said(&error))
}

/// The value of an expression in the scope, written as an integer.
fn value_in(scope: &Scope, reading: &Reading<'_>, expression: &str) -> Result<String, Kind> {
    let environment = scope.environment(reading, None);
    equation::evaluate(
        expression,
        &environment,
        None,
        &mut Budget::new(Limits::interactive()),
    )
    .map(|evaluation| evaluation.value.to_big_integer().to_string())
    .map_err(|error| error.kind)
}

/// The names of the scope's definitions, parsed and waiting.
fn defined_names(scope: &Scope) -> Vec<String> {
    scope
        .definitions()
        .into_iter()
        .map(|definition| definition.name)
        .collect()
}

/// The names of the definitions that wait.
fn waiting(scope: &Scope) -> Vec<String> {
    scope
        .waiting()
        .map(|definition| definition.name.clone())
        .collect()
}

#[test]
fn a_variable_and_a_function_are_one_scope() {
    with_reading(|reading| {
        let mut scope = Scope::new();
        scope.assign("a", Number::integer(PRECISION, 3), reading);
        define(&mut scope, reading, "f(x)=a\u{d7}x").unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(value_in(&scope, reading, "f(2)"), Ok("6".to_owned()));
        scope.assign("a", Number::integer(PRECISION, 5), reading);
        assert_eq!(
            value_in(&scope, reading, "f(2)"),
            Ok("10".to_owned()),
            "a function reads the variable as it is when called"
        );
        assert!(scope.remove_variable("a"));
        assert!(!scope.remove_variable("a"), "deleted once");
        assert_eq!(value_in(&scope, reading, "a"), Err(Kind::UnknownVariable));
        assert!(scope.is_defined_function("f"));
        assert!(!scope.is_defined_function("F"), "by the name as defined");
        assert!(scope.remove_function("f"));
        assert!(!scope.remove_function("f"));
        assert_eq!(defined_names(&scope), Vec::<String>::new());
    });
}

#[test]
fn a_function_that_would_call_itself_is_refused_with_its_chain() {
    with_reading(|reading| {
        let mut scope = Scope::new();
        define(&mut scope, reading, "g(x)=x+1").unwrap_or_else(|why| panic!("{why}"));
        define(&mut scope, reading, "h(x)=sin(g(x))").unwrap_or_else(|why| panic!("{why}"));
        define(&mut scope, reading, "f(x)=h(x)\u{d7}2").unwrap_or_else(|why| panic!("{why}"));
        // g would call f, which calls h, which calls g.
        let refused = define(&mut scope, reading, "g(x)=f(x)");
        assert_eq!(
            refused,
            Err(
                "Function \u{201c}g\u{201d} would call itself: g \u{2192} f \u{2192} h \u{2192} g"
                    .to_owned()
            )
        );
        assert_eq!(
            value_in(&scope, reading, "g(1)"),
            Ok("2".to_owned()),
            "g is kept"
        );
        // Directly, and through an argument.
        assert_eq!(
            define(&mut scope, reading, "f(x)=f(x)"),
            Err("Function \u{201c}f\u{201d} would call itself: f \u{2192} f".to_owned())
        );
        assert_eq!(
            define(&mut scope, reading, "g(x)=max(1;f(x))"),
            Err(
                "Function \u{201c}g\u{201d} would call itself: g \u{2192} f \u{2192} h \u{2192} g"
                    .to_owned()
            )
        );
        // A definition that calls another twice, and one that does not
        // close a circle, are taken.
        define(&mut scope, reading, "k(x)=g(x)+g(x)").unwrap_or_else(|why| panic!("{why}"));
        define(&mut scope, reading, "g(x)=2\u{d7}x").unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(value_in(&scope, reading, "k(3)"), Ok("12".to_owned()));
    });
}

#[test]
fn the_refusal_is_the_engine_s_message() {
    with_reading(|reading| {
        let mut scope = Scope::new();
        define(&mut scope, reading, "f(x)=x").unwrap_or_else(|why| panic!("{why}"));
        let function = function_of(&scope, reading, "f(x)=f(x)");
        let error = scope.define(function, reading).err();
        let error = error.unwrap_or_else(|| panic!("refused"));
        assert_eq!(error.kind, Kind::Invalid);
        assert_eq!(error.text.message, text::FUNCTION_CIRCLE);
        assert_eq!(error.text.arguments, ["f", "f \u{2192} f"]);
        assert_eq!(error.span, None);
    });
}

#[test]
fn an_inverse_a_person_defines_is_a_call_of_the_graph() {
    with_reading(|reading| {
        let mut scope = Scope::new();
        let inverse = UserFunction::new(
            definition_written("f\u{207b}\u{b9}(x)=x"),
            function_of(&scope, reading, "f(x)=x").body().clone(),
        );
        scope
            .define(inverse, reading)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        define(&mut scope, reading, "f(x)=x").unwrap_or_else(|why| panic!("{why}"));
        define(&mut scope, reading, "g(x)=f\u{207b}\u{b9}(x)")
            .unwrap_or_else(|why| panic!("{why}"));
        let body = function_of(&scope, reading, "f(x)=g(x)").body().clone();
        let closing = UserFunction::new(definition_written("f\u{207b}\u{b9}(x)=g(x)"), body);
        let refused = scope.define(closing, reading).err();
        assert_eq!(
            refused.map(|error| error.text.arguments),
            Some(vec![
                "f\u{207b}\u{b9}".to_owned(),
                "f\u{207b}\u{b9} \u{2192} g \u{2192} f\u{207b}\u{b9}".to_owned()
            ])
        );
    });
}

#[test]
fn definitions_restored_out_of_order_are_parsed_once_what_they_call_is() {
    with_reading(|reading| {
        let mut scope = Scope::new();
        scope.restore(
            vec![
                definition_written("double(x)=twice(x)"),
                definition_written("twice(x)=2\u{d7}x"),
                definition_written("broken(x)=x+"),
            ],
            reading,
        );
        assert_eq!(value_in(&scope, reading, "double(4)"), Ok("8".to_owned()));
        assert_eq!(waiting(&scope), ["broken"]);
        assert_eq!(defined_names(&scope), ["broken", "double", "twice"]);
        // A name defined since a worksheet was read stays over its entry.
        define(&mut scope, reading, "seven(x)=7").unwrap_or_else(|why| panic!("{why}"));
        scope.restore(
            vec![
                definition_written("seven(x)=8"),
                definition_written("twice(x)=3"),
            ],
            reading,
        );
        assert_eq!(value_in(&scope, reading, "seven(0)"), Ok("7".to_owned()));
        assert_eq!(value_in(&scope, reading, "twice(5)"), Ok("10".to_owned()));
        scope.restore(vec![definition_written("broken(x)=1")], reading);
        assert_eq!(waiting(&scope), ["broken"], "the waiting one stays too");
        assert!(scope.is_defined_function("broken"));
        assert!(scope.remove_function("broken"));
        assert_eq!(waiting(&scope), Vec::<String>::new());
    });
}

#[test]
fn a_waiting_definition_is_parsed_when_a_variable_comes() {
    with_reading(|reading| {
        let mut scope = Scope::new();
        scope.restore(vec![definition_written("f(x)=x\u{d7}scale")], reading);
        let defined = matches!(scope.functions().get("f"), Some(Function::User(_)));
        let calls = value_in(&scope, reading, "f(2)");
        // Whether a name not yet defined parses as a variable is the
        // language's; either way, once the variable comes, the call works.
        scope.assign("scale", Number::integer(PRECISION, 4), reading);
        assert_eq!(
            value_in(&scope, reading, "f(2)"),
            Ok("8".to_owned()),
            "{defined} {calls:?}"
        );
        assert_eq!(waiting(&scope), Vec::<String>::new());
    });
}

#[test]
fn restored_definitions_that_would_call_each_other_keep_waiting() {
    with_reading(|reading| {
        let mut scope = Scope::new();
        scope.restore(vec![definition_written("a(x)=x")], reading);
        scope.restore(vec![definition_written("b(x)=a(x)")], reading);
        // A worksheet written by hand could say a circle of calls: the
        // definition that would close it is never parsed.
        scope.remove_function("a");
        scope.restore(vec![definition_written("a(x)=b(x)")], reading);
        assert_eq!(waiting(&scope), ["a"]);
        assert_eq!(
            value_in(&scope, reading, "b(1)"),
            Err(Kind::UnknownFunction)
        );
    });
}

#[test]
fn an_evaluation_in_the_scope_sees_the_answer_given() {
    with_reading(|reading| {
        let scope = Scope::new();
        let answer = Number::integer(PRECISION, 41);
        let environment = scope.environment(reading, Some(&answer));
        let evaluation = equation::evaluate(
            "_+1",
            &environment,
            None,
            &mut Budget::new(Limits::interactive()),
        );
        assert_eq!(
            evaluation
                .map(|evaluation| evaluation.value.to_big_integer().to_string())
                .ok(),
            Some("42".to_owned())
        );
        let assignment = equation::evaluate(
            "x=2",
            &environment,
            None,
            &mut Budget::new(Limits::interactive()),
        );
        assert!(matches!(
            assignment.map(|evaluation| evaluation.effect),
            Ok(Some(Effect::Assignment { .. }))
        ));
    });
}

#[test]
fn every_view_has_its_word_group_and_width() {
    let words: Vec<&str> = View::ALL.iter().map(|view| view.word()).collect();
    assert_eq!(
        words,
        [
            "basic",
            "scientific",
            "programming",
            "financial",
            "conversion"
        ]
    );
    for view in View::ALL {
        assert_eq!(View::of_word(view.word()), Some(view));
        assert_eq!(view.group(), Group::Calculate);
    }
    for retired in ["advanced", "keyboard", "units", ""] {
        assert_eq!(View::of_word(retired), None, "{retired:?}");
    }
    assert_eq!(View::default(), View::Basic);
    let with_display: Vec<View> = View::ALL
        .into_iter()
        .filter(|view| view.has_display())
        .collect();
    assert_eq!(
        with_display,
        [
            View::Basic,
            View::Scientific,
            View::Programming,
            View::Financial
        ]
    );
    let wide: Vec<View> = View::ALL
        .into_iter()
        .filter(|view| view.is_wide())
        .collect();
    assert_eq!(wide, [View::Scientific, View::Programming, View::Financial]);
}

#[test]
fn a_circle_through_a_name_called_by_its_lower_case_is_refused() {
    with_reading(|reading| {
        let mut scope = Scope::new();
        define(&mut scope, reading, "f(x)=x").unwrap_or_else(|why| panic!("{why}"));
        define(&mut scope, reading, "g(x)=F(x)").unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(value_in(&scope, reading, "g(4)"), Ok("4".to_owned()));
        let refused = define(&mut scope, reading, "F(x)=g(x)");
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.contains("g \u{2192} F")),
            "{refused:?}"
        );
    });
}

#[test]
fn calls_through_a_deleted_function_and_one_reached_twice_close_no_circle() {
    with_reading(|reading| {
        let mut scope = Scope::new();
        for definition in ["h(x)=x", "b(x)=h(x)", "d(x)=x", "p(x)=d(x)", "q(x)=d(x)"] {
            define(&mut scope, reading, definition).unwrap_or_else(|why| panic!("{why}"));
        }
        assert!(scope.remove_function("h"));
        // The search passes `h`, which is defined no more, and `d` twice,
        // through `p` and through `q`, and finds no way back to `c`.
        define(&mut scope, reading, "c(x)=b(x)+p(x)+q(x)").unwrap_or_else(|why| panic!("{why}"));
        assert!(scope.is_defined_function("c"));
        assert_eq!(value_in(&scope, reading, "p(2)+q(3)"), Ok("5".to_owned()));
    });
}

/// A function's name of letters alone, `fa` for 0.
fn named(number: usize) -> String {
    let mut written = String::new();
    let mut rest = number;
    loop {
        written.insert(0, char::from(b'a' + u8::try_from(rest % 26).unwrap_or(0)));
        rest /= 26;
        if rest == 0 {
            return format!("f{written}");
        }
    }
}

#[test]
fn no_more_functions_than_a_scope_holds_are_defined() {
    with_reading(|reading| {
        let mut scope = Scope::new();
        for number in 0..MOST_FUNCTIONS {
            define(&mut scope, reading, &format!("{}(x)=x", named(number)))
                .unwrap_or_else(|why| panic!("{why}"));
        }
        let refused = define(
            &mut scope,
            reading,
            &format!("{}(x)=x", named(MOST_FUNCTIONS)),
        );
        assert_eq!(
            refused,
            Err(format!(
                "A worksheet holds at most {MOST_FUNCTIONS} functions: delete one first"
            ))
        );
        // A function defined anew takes no more room.
        define(&mut scope, reading, &format!("{}(x)=2x", named(0)))
            .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(defined_names(&scope).len(), MOST_FUNCTIONS);
        // Nor do definitions restored past the most.
        let more: Vec<Definition> = (MOST_FUNCTIONS..MOST_FUNCTIONS + 5)
            .map(|number| definition_written(&format!("{}(x)=x", named(number))))
            .collect();
        scope.restore(more, reading);
        assert_eq!(defined_names(&scope).len(), MOST_FUNCTIONS);
    });
}

#[test]
fn a_chain_as_long_as_a_scope_holds_is_restored_in_any_order_and_closed_by_none() {
    with_reading(|reading| {
        // Each function calls the next by name, the last none: in the
        // order of their names each waits for all after it.
        let last = MOST_FUNCTIONS - 1;
        let chain: Vec<Definition> = (0..MOST_FUNCTIONS)
            .map(|number| {
                let body = if number == last {
                    "x+1".to_owned()
                } else {
                    format!("{}(x)", named(number + 1))
                };
                definition_written(&format!("{}(x)={body}", named(number)))
            })
            .collect();
        let mut scope = Scope::new();
        scope.restore(chain, reading);
        assert_eq!(scope.waiting().count(), 0, "every definition parsed");
        // The last ten of the chain, within the budget's depth of calls.
        assert_eq!(
            value_in(&scope, reading, &format!("{}(1)", named(last - 10))),
            Ok("2".to_owned())
        );
        let closing = definition_written(&format!("{}(x)={}(x)", named(last), named(0)));
        let environment = scope.environment(reading, None);
        let function = equation::define(
            closing,
            &environment,
            &mut Budget::new(Limits::interactive()),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refused = scope
            .define(function, reading)
            .map_err(|error| atomos_error::said(&error));
        // The whole chain is said, from the function redefined back to it.
        let path: Vec<String> = std::iter::once(named(last))
            .chain((0..MOST_FUNCTIONS).map(named))
            .collect();
        let path = path.join(" \u{2192} ");
        assert!(
            refused.as_ref().is_err_and(|why| why.ends_with(&path)),
            "{refused:?}"
        );
    });
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_chain_of_definitions_never_closes_a_circle(length in 2_usize..8, closing in 0_usize..8) {
        with_reading(|reading| {
            let name = |index: usize| format!("f{}", char::from(b'a' + u8::try_from(index).unwrap_or(0)));
            let mut scope = Scope::new();
            define(&mut scope, reading, &format!("{}(x)=x", name(0))).unwrap_or_else(|why| panic!("{why}"));
            for index in 1..length {
                define(&mut scope, reading, &format!("{}(x)={}(x)+1", name(index), name(index - 1)))
                    .unwrap_or_else(|why| panic!("{why}"));
            }
            let last = length - 1;
            let top = closing % length;
            // The first function redefined to call any of the chain closes
            // a circle through every function from it down to the first.
            let refused = define(&mut scope, reading, &format!("{}(x)={}(x)", name(0), name(top)));
            let mut chain: Vec<String> = vec![name(0)];
            chain.extend((0..=top).rev().map(name));
            let expected = format!(
                "Function \u{201c}{}\u{201d} would call itself: {}",
                name(0),
                chain.join(" \u{2192} ")
            );
            prop_assert_eq!(refused, Err(expected));
            prop_assert_eq!(value_in(&scope, reading, &format!("{}(0)", name(last))), Ok(last.to_string()));
            Ok(())
        })?;
    }
}
