// SPDX-License-Identifier: GPL-3.0-or-later

//! The bounds of an evaluation: GNOME Calculator 51.1's
//! `test_evaluation_budget` (tests/test-equation.vala:937), each check a
//! test of its own, and the bounds this port adds against the stack --
//! brackets, operator chains and user functions calling one another -- and
//! against a person who cancels.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use atomos_calculator_model::budget::{Budget, Limits, STACK_BYTES};
use atomos_calculator_model::equation::{
    self, ENGLISH_KEYWORDS, Effect, Environment, Evaluation, Settings,
};
use atomos_calculator_model::error::{Error, Kind};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::text::{self, Text};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use proptest::prelude::*;

/// Evaluates an expression in decimal and degrees, with the person's
/// functions given, within a budget.
fn bounded(
    expression: &str,
    functions: &Functions,
    budget: &mut Budget,
) -> Result<Evaluation, Error> {
    let variables = Variables::new();
    let units = Units::english();
    let environment = Environment {
        settings: Settings {
            word_size: 32,
            ..Settings::default()
        },
        variables: &variables,
        functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    equation::evaluate(expression, &environment, None, budget)
}

/// The kind of failure an expression ends in within a budget.
fn failure_kind(expression: &str, budget: &mut Budget) -> Option<Kind> {
    bounded(expression, &Functions::new(), budget)
        .err()
        .map(|error| error.kind)
}

/// Runs a check on a thread of the stack the engine asks for, as the
/// program evaluates.
fn on_the_engine_stack(check: impl FnOnce() + Send + 'static) {
    let thread = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(check)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}

/// A search provider's budget of upstream's, without a deadline: what
/// these tests hold is its limits, never the clock.
fn search() -> Budget {
    Budget::new(Limits::search())
}

/// test-equation.vala:950: a sum fits a search provider's budget.
#[test]
fn a_sum_fits_the_search_budget() {
    let evaluation = bounded("1+1", &Functions::new(), &mut search());
    assert_eq!(
        evaluation
            .map(|evaluation| evaluation.value.to_integer())
            .ok(),
        Some(2)
    );
}

/// test-equation.vala:966: the factorial of a large number exceeds it.
#[test]
fn a_huge_factorial_exceeds_the_search_budget() {
    assert_eq!(
        failure_kind("123456789!", &mut search()),
        Some(Kind::ResourceLimit)
    );
}

/// test-equation.vala:987: a constant to a superscript power is bounded
/// as a power is.
#[test]
fn a_superscript_power_of_a_constant_is_bounded() {
    assert_eq!(
        failure_kind(
            "pi\u{b9}\u{2070}\u{2070}\u{2070}\u{2070}\u{b9}",
            &mut search()
        ),
        Some(Kind::ResourceLimit)
    );
}

/// test-equation.vala:1006: a deadline already past times out.
#[test]
fn a_deadline_already_past_times_out() {
    // A deadline of now has passed by the time it is asked.
    let past = Instant::now();
    let mut budget = Budget::new(Limits::interactive()).until(past);
    assert_eq!(failure_kind("1+1", &mut budget), Some(Kind::TimedOut));
}

/// test-equation.vala:1026: an expression longer than allowed is refused.
#[test]
fn an_expression_longer_than_allowed_is_refused() {
    let mut limits = Limits::interactive();
    limits.input_characters = 2;
    assert_eq!(
        failure_kind("1+1", &mut Budget::new(limits)),
        Some(Kind::ResourceLimit)
    );
}

/// test-equation.vala:1048: `1+1` takes six steps, and capturing the
/// operation `=` repeats takes none.
#[test]
fn a_sum_leaves_a_step_of_seven() {
    let mut limits = Limits::interactive();
    limits.steps = 7;
    let mut budget = Budget::new(limits);
    let evaluation = bounded("1+1", &Functions::new(), &mut budget);
    assert!(evaluation.is_ok_and(|evaluation| evaluation.last_operation.is_some()));
    assert_eq!(budget.steps(), 6);
    assert!(budget.charge(1).is_ok(), "the seventh step is left");
    assert_eq!(
        budget.charge(1).err().map(|error| error.kind),
        Some(Kind::ResourceLimit)
    );
}

#[test]
fn a_cancelled_evaluation_times_out() {
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut budget = Budget::new(Limits::interactive()).cancelled_by(cancelled);
    let error = bounded("1+1", &Functions::new(), &mut budget).err();
    assert_eq!(error.as_ref().map(|error| error.kind), Some(Kind::TimedOut));
    assert_eq!(
        error.map(|error| atomos_error::said(&error)).as_deref(),
        Some("Evaluation timed out")
    );
}

#[test]
fn too_many_tokens_are_refused() {
    let mut limits = Limits::interactive();
    limits.tokens = 3;
    assert_eq!(
        failure_kind("1+1+1", &mut Budget::new(limits)),
        Some(Kind::ResourceLimit)
    );
    assert_eq!(
        failure_kind("1+1", &mut Budget::new(limits)),
        Some(Kind::ResourceLimit),
        "the end is a token too"
    );
}

#[test]
fn brackets_nested_beyond_the_bound_are_too_complex() {
    on_the_engine_stack(|| {
        let deep = format!("{}1{}", "(".repeat(60), ")".repeat(60));
        let evaluation = bounded(
            &deep,
            &Functions::new(),
            &mut Budget::new(Limits::interactive()),
        );
        assert_eq!(
            evaluation
                .map(|evaluation| evaluation.value.to_integer())
                .ok(),
            Some(1)
        );
        let deeper = format!("{}1{}", "(".repeat(5000), ")".repeat(5000));
        let error = bounded(
            &deeper,
            &Functions::new(),
            &mut Budget::new(Limits::interactive()),
        )
        .err();
        assert_eq!(
            error.as_ref().map(|error| error.kind),
            Some(Kind::ResourceLimit)
        );
        assert_eq!(
            error.map(|error| atomos_error::said(&error)).as_deref(),
            Some("Expression is too complex")
        );
    });
}

#[test]
fn function_calls_nested_beyond_the_bound_are_too_complex() {
    on_the_engine_stack(|| {
        let deep = format!("{}0{}", "sin(".repeat(60), ")".repeat(60));
        let evaluation = bounded(
            &deep,
            &Functions::new(),
            &mut Budget::new(Limits::interactive()),
        );
        assert_eq!(
            evaluation
                .map(|evaluation| evaluation.value.to_integer())
                .ok(),
            Some(0)
        );
        let deeper = format!("{}1{}", "sin(".repeat(5000), ")".repeat(5000));
        assert_eq!(
            failure_kind(&deeper, &mut Budget::new(Limits::interactive())),
            Some(Kind::ResourceLimit)
        );
    });
}

#[test]
fn an_operator_chain_deeper_than_the_bound_is_too_complex() {
    on_the_engine_stack(|| {
        let long = format!("1{}", "+1".repeat(990));
        let evaluation = bounded(
            &long,
            &Functions::new(),
            &mut Budget::new(Limits::interactive()),
        );
        assert_eq!(
            evaluation
                .map(|evaluation| evaluation.value.to_integer())
                .ok(),
            Some(991)
        );
        let longer = format!("1{}", "+1".repeat(100_000));
        assert_eq!(
            failure_kind(&longer, &mut Budget::new(Limits::interactive())),
            Some(Kind::ResourceLimit)
        );
        let powers = format!("2{}", "^1".repeat(100_000));
        assert_eq!(
            failure_kind(&powers, &mut Budget::new(Limits::interactive())),
            Some(Kind::ResourceLimit)
        );
    });
}

#[test]
fn functions_calling_each_other_endlessly_stop_at_the_call_depth() {
    let mut functions = Functions::new();
    let define = |text: &str, functions: &mut Functions| {
        let evaluation = bounded(text, functions, &mut Budget::new(Limits::interactive()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let Some(Effect::Definition(function)) = evaluation.effect else {
            panic!("{text:?} defines a function")
        };
        functions
            .define(function)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    define("f(x)=x+1", &mut functions);
    define("g(x)=f(x)", &mut functions);
    define("f(x)=g(x)", &mut functions);
    let error = bounded("f(1)", &functions, &mut Budget::new(Limits::interactive())).err();
    assert_eq!(
        error.as_ref().map(|error| error.kind),
        Some(Kind::ResourceLimit)
    );
    let said = error.map_or_else(String::new, |error| atomos_error::said(&error));
    assert!(said.contains("recursion is too deep"), "{said}");
}

#[test]
fn a_power_beyond_its_bound_is_refused() {
    let mut limits = Limits::interactive();
    limits.power_exponent = 10;
    assert_eq!(
        failure_kind("2^11", &mut Budget::new(limits)),
        Some(Kind::ResourceLimit)
    );
    assert_eq!(
        failure_kind("2\u{b9}\u{b9}", &mut Budget::new(limits)),
        Some(Kind::ResourceLimit)
    );
}

/// The failure an expression ends in under the interactive bounds, said.
fn interactive_failure(expression: &str) -> Option<(Kind, String)> {
    let mut budget = Budget::new(Limits::interactive());
    bounded(expression, &Functions::new(), &mut budget)
        .err()
        .map(|error| (error.kind, atomos_error::said(&error)))
}

#[test]
fn the_interactive_bounds_refuse_a_paste_too_long_or_of_too_many_tokens() {
    let limits = Limits::interactive();
    assert_eq!((limits.input_characters, limits.tokens), (1 << 16, 1 << 16));
    let long = "1".repeat((1 << 16) + 1);
    assert_eq!(
        interactive_failure(&long),
        Some((
            Kind::ResourceLimit,
            Text::of(text::EXPRESSION_TOO_LONG).to_string()
        ))
    );
    let many = "1+".repeat(1 << 15);
    assert_eq!(many.chars().count(), 1 << 16);
    assert_eq!(
        interactive_failure(&many),
        Some((
            Kind::ResourceLimit,
            Text::of(text::EXPRESSION_TOO_COMPLEX).to_string()
        )),
        "65 536 tokens and the end"
    );
}

#[test]
fn a_long_chain_nested_in_many_calls_is_parsed_without_copies() {
    on_the_engine_stack(|| {
        let nested = |depth: usize, terms: usize| {
            format!(
                "{}{}1{}",
                "sin(".repeat(depth),
                "1+".repeat(terms),
                ")".repeat(depth)
            )
        };
        // The reviewer's paste of 200 KB: refused at once by its length.
        assert_eq!(
            interactive_failure(&nested(590, 50_000)).map(|(kind, _)| kind),
            Some(Kind::ResourceLimit)
        );
        // Within the bounds: each of the 55 call levels once held a copy
        // of the chain's 60 000 tokens; the chain is deeper than the
        // evaluator descends, which it reports.
        assert_eq!(
            interactive_failure(&nested(55, 30_000)),
            Some((
                Kind::ResourceLimit,
                Text::of(text::EXPRESSION_TOO_COMPLEX).to_string()
            ))
        );
        let mut budget = Budget::new(Limits::interactive());
        let shallow = bounded(&nested(55, 100), &Functions::new(), &mut budget);
        assert!(shallow.is_ok(), "a chain of a hundred terms in 55 calls");
    });
}

/// What a person may type, in pieces: numbers, names, operators, brackets
/// and the sizes that once outlasted any budget.
const TYPED_PIECES: &[&str] = &[
    "1",
    "2",
    "0.5",
    "3.",
    "x",
    "i",
    "e",
    "\u{3c0}",
    "+",
    "\u{2212}",
    "\u{d7}",
    "\u{f7}",
    "^",
    "\u{b2}",
    "\u{207b}\u{b9}",
    "!",
    "%",
    "(",
    ")",
    "|",
    "\u{221a}",
    "sin",
    "cos",
    "tan",
    "sinh",
    "ln",
    "log",
    "mod",
    "xor",
    "not",
    "ncr",
    "gcd",
    "modexp",
    "rand",
    "=",
    ";",
    " in ",
    "km",
    "\u{b0}",
    "2^(30000000.5)",
    "9^9^9^9",
    "99999999!",
    "\u{2081}\u{2080}\u{2080}\u{2080}",
    "\u{2079}\u{2079}\u{2079}\u{2079}\u{2079}\u{2079}\u{2079}\u{2079}\u{2079}\u{2079}\u{2079}",
    "0x1F",
    "1e5",
    "f(x)=",
    "@",
    " ",
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// R15.1: whatever is typed ends in a value or an error, never in a
    /// panic; where it took more steps than its budget holds, it ended in
    /// the budget's failure.
    #[test]
    fn typed_pieces_never_panic_or_outrun_the_search_budget(
        pieces in prop::collection::vec(prop::sample::select(TYPED_PIECES), 0..24),
        base in prop::sample::select(vec![2u32, 8, 10, 16]),
    ) {
        let expression = pieces.concat();
        let steps = std::thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn(move || {
                let variables = Variables::new();
                let functions = Functions::new();
                let units = Units::english();
                let environment = Environment {
                    settings: Settings { base, ..Settings::default() },
                    variables: &variables,
                    functions: &functions,
                    units: &units,
                    answer: None,
                    keywords: ENGLISH_KEYWORDS,
                };
                let mut budget = Budget::new(Limits::search());
                let outcome = equation::evaluate(&expression, &environment, None, &mut budget);
                (budget.steps(), outcome.err().map(|error| error.kind))
            })
            .map(std::thread::JoinHandle::join);
        match steps {
            Ok(Ok((steps, kind))) => prop_assert!(
                steps <= Limits::search().steps || kind == Some(Kind::ResourceLimit),
                "{steps} steps ended in {kind:?}"
            ),
            Ok(Err(panic)) => std::panic::resume_unwind(panic),
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
}
