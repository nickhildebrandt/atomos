// SPDX-License-Identifier: GPL-3.0-or-later

//! The bounds of an evaluation: GNOME Calculator 51.1's
//! `test_evaluation_budget` (tests/test-equation.vala:937), each check a
//! test of its own, and the bounds this port adds against the stack --
//! brackets, operator chains and user functions calling one another -- and
//! against a person who cancels.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use atomos_calculator_model::answers;
use atomos_calculator_model::budget::{
    ARGUMENT_SPREAD, Budget, EXACT_LOG_FACTORIAL, Limits, MOMENT, QUOTIENT_SPREAD, STACK_BYTES,
    TANGENT_PART, TURN_BITS,
};
use atomos_calculator_model::equation::{
    self, ENGLISH_KEYWORDS, Effect, Environment, Evaluation, Settings,
};
use atomos_calculator_model::error::{Error, Kind};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::{
    AngleUnit, DEFAULT_PRECISION, MAXIMUM_PRECISION, Number, argument_spread, quotient_spread,
};
use atomos_calculator_model::text::{self, Text};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use atomos_testkit::address_space;
use atomos_testkit::budget::held::thread_time;
use atomos_testkit::own_time::{Within, own_time};
use atomos_testkit::timeout::Timeout;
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

/// A budget of no work of its own is spent as it is made.
#[test]
fn a_budget_of_no_own_time_times_out() {
    let mut budget = Budget::new(Limits::search()).within_own_time(Duration::ZERO);
    assert_eq!(failure_kind("1+1", &mut budget), Some(Kind::TimedOut));
}

/// A budget of the evaluating thread's own processor time: a wait for
/// another thread's work -- as a wait for a processor is -- spends none
/// of it, however long it takes on the clock; the thread's own work
/// spends it.
#[test]
fn only_the_evaluating_thread_s_own_work_spends_its_budget() {
    let work = answers::BUDGET;
    spent_only_by_own_work(Budget::new(Limits::search()).within_own_time(work), work);
}

/// The search's budget is the answering thread's own processor time, not
/// the clock (chancereds4, 2026-12-28: the search's 30 ms on the clock
/// answered "2 + 3" with no value under load; roadmap M22.52, amended
/// 2026-12-28).
#[test]
fn the_search_s_budget_is_spent_only_by_the_answering_thread_s_own_work() {
    spent_only_by_own_work(answers::budget(answers::BUDGET), answers::BUDGET);
}

/// Holds that `budget`, made on this thread for `work` of its own, is
/// spent by none of a wait however long on the clock, and by `work` of
/// the thread's own.
fn spent_only_by_own_work(mut budget: Budget, work: Duration) {
    // Another thread works twice the budget of its own processor time,
    // which takes at least as long on the clock, while this one waits.
    let (done, finished) = mpsc::channel();
    let other = std::thread::spawn(move || {
        worked_for(work * 2);
        let _ = done.send(());
    });
    assert_eq!(
        finished.recv_timeout(Timeout::Answer.duration()),
        Ok(()),
        "the other thread's work ended"
    );
    assert!(other.join().is_ok(), "the other thread ended");
    assert_eq!(
        bounded("1+1", &Functions::new(), &mut budget)
            .map(|evaluation| evaluation.value.to_integer())
            .ok(),
        Some(2),
        "a wait past the budget on the clock spent none of it"
    );
    worked_for(work);
    assert_eq!(failure_kind("1+1", &mut budget), Some(Kind::TimedOut));
}

/// A budget of its own time checked on a thread other than the one that
/// made it is judged by the clock: the maker's thread, idle, never holds
/// it open.
#[test]
fn a_budget_of_own_time_checked_on_another_thread_ends_by_the_clock() {
    let work = answers::BUDGET;
    let mut budget = Budget::new(Limits::search()).within_own_time(work);
    let (done, checked) = mpsc::channel();
    let other = std::thread::spawn(move || {
        // Its own work takes at least as long on the clock.
        worked_for(work);
        let _ = done.send(failure_kind("1+1", &mut budget));
    });
    assert_eq!(
        checked.recv_timeout(Timeout::Answer.duration()),
        Ok(Some(Kind::TimedOut)),
        "the budget ended by the clock on the other thread"
    );
    assert!(other.join().is_ok(), "the other thread ended");
}

/// Keeps the calling thread at work until it has used `work` more of its
/// own processor time.
fn worked_for(work: Duration) {
    let began = thread_time();
    while thread_time().saturating_sub(began) < work {
        std::hint::spin_loop();
    }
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

/// A function of several arguments that folds them, as `gcd` and `lcm` do.
type Fold = fn(&[Number], &mut Budget) -> Result<Number, Error>;

/// `real + imaginary i` of two integers at the program's precision.
fn gaussian(real: i64, imaginary: i64) -> Number {
    Number::complex(
        &Number::integer(DEFAULT_PRECISION, real),
        &Number::integer(DEFAULT_PRECISION, imaginary),
    )
}

/// The bound of the part a complex tangent cancels in, as an integer.
fn tangent_part() -> i64 {
    i64::try_from(TANGENT_PART).unwrap_or(i64::MAX)
}

/// The variable that makes this binary the process of its own of
/// [`the_inverse_sine_family_answers_on_the_unit_hyperbola_at_once_in_little_memory`].
const ON_THE_HYPERBOLA: &str = "ATOMOS_CALCULATOR_ON_THE_HYPERBOLA";

/// Points of the unit hyperbola `x^2 - y^2 = 1` as a person types them, under
/// each function that meets MPC's loop there, and the parts of the value,
/// mpmath's rounded to a double: the property test's case of 2026-12-27
/// (`asinh(0.75-1.25i)`, whose `iz` is `1.25 + 0.75i`) among them, and a
/// point of `k = 2` with a negative real part, whose inverse cosine is the
/// supplement the crate rounds by a loop of its own.
const ON_THE_UNIT_HYPERBOLA: [(&str, f64, f64); 4] = [
    (
        "asin(1.25+0.75i)",
        0.911_738_290_968_487_7,
        1.031_718_534_447_780_2,
    ),
    (
        "acos(-1.25+0.75i)",
        2.482_534_617_763_384_2,
        -1.031_718_534_447_780_2,
    ),
    (
        "asinh(0.75-1.25i)",
        1.031_718_534_447_780_2,
        -0.911_738_290_968_487_7,
    ),
    (
        "acosh(-2.125-1.875i)",
        1.732_378_953_337_931_5,
        -2.387_464_871_090_591,
    ),
];

/// Verifies: REQ-NUM-13, REQ-NUM-8. Technique: boundary. Oracle: reference.
///
/// The inverse sine, the inverse cosine and both inverse hyperbolic
/// functions of points of the unit hyperbola, where MPC raises its working
/// precision without end -- 4 GiB in four seconds, and 214 GiB of a build
/// VM -- are answered as the expression is typed: each within a second of
/// its own time, at the interactive budget and the default precision, in a
/// process of its own with 256 MiB of address space beyond what it maps,
/// and each part the value mpmath gives, to a double.
#[test]
fn the_inverse_sine_family_answers_on_the_unit_hyperbola_at_once_in_little_memory() {
    if std::env::var_os(ON_THE_HYPERBOLA).is_some() {
        address_space::bound(1 << 28)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        on_the_engine_stack(|| {
            for (expression, real, imaginary) in ON_THE_UNIT_HYPERBOLA {
                let (evaluation, took) = own_time(|| {
                    bounded(
                        expression,
                        &Functions::new(),
                        &mut Budget::new(Limits::interactive()),
                    )
                });
                let value = evaluation
                    .unwrap_or_else(|error| panic!("{expression}: {}", atomos_error::said(&error)))
                    .value;
                assert!(took < MOMENT, "{expression} took {took:?}");
                assert_eq!(
                    (value.real().to_f64(), value.imaginary().to_f64()),
                    (real, imaginary),
                    "{expression}"
                );
            }
        });
        return;
    }
    let output = address_space::alone(
        "the_inverse_sine_family_answers_on_the_unit_hyperbola_at_once_in_little_memory",
        ON_THE_HYPERBOLA,
        "1",
        Timeout::Start,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        output.status.success(),
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout)
    );
}

/// Verifies: REQ-NUM-8. Technique: boundary. Oracle: specification.
///
/// A complex tangent whose imaginary part, and a complex hyperbolic tangent
/// whose real part, is beyond the bound MPC 1.3.1 ends within the moment
/// at (measurement 0233) is refused at once as a resource limit -- the
/// call at 10^7 would take minutes -- and one at the bound is answered.
#[test]
fn a_complex_tangent_beyond_the_part_it_cancels_in_is_refused_at_once() {
    let bound = tangent_part();
    for part in [bound + 1, 10_000_000] {
        let tangent = gaussian(1, part).tangent(AngleUnit::Radians);
        assert_eq!(
            tangent.err().map(|error| error.kind),
            Some(Kind::ResourceLimit),
            "tan(1 + {part}i)"
        );
        let negative = gaussian(1, -part).tangent(AngleUnit::Degrees);
        assert_eq!(
            negative.err().map(|error| error.kind),
            Some(Kind::ResourceLimit),
            "tan(1 - {part}i)"
        );
        let hyperbolic = gaussian(part, 1).hyperbolic_tangent();
        assert_eq!(
            hyperbolic.err().map(|error| error.kind),
            Some(Kind::ResourceLimit),
            "tanh({part} + i)"
        );
    }
    let within = gaussian(1, bound)
        .tangent(AngleUnit::Radians)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(within.imaginary().to_f64(), 1.0);
    let hyperbolic = gaussian(-bound, 1)
        .hyperbolic_tangent()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(hyperbolic.real().to_f64(), -1.0);
}

/// Verifies: REQ-NUM-8. Technique: partition. Oracle: relation.
///
/// A complex angle is in radians in every unit (as GNOME Calculator
/// takes it), so the bound on its imaginary part bounds the very operand
/// MPC's `tan` gets: in degrees and gradians, `tan(1 + (b + 1)i)` -- whose
/// imaginary part, were it converted, would fall far within the bound `b`
/// -- is refused as in radians, and `tan(1 + bi)` is, to the bit, the
/// answer in radians.
#[test]
fn a_complex_angle_is_bounded_as_the_radians_mpc_gets_in_every_unit() {
    let bound = tangent_part();
    let in_radians = gaussian(1, bound)
        .tangent(AngleUnit::Radians)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for unit in [AngleUnit::Degrees, AngleUnit::Gradians] {
        let beyond = gaussian(1, bound + 1).tangent(unit);
        assert_eq!(
            beyond.err().map(|error| error.kind),
            Some(Kind::ResourceLimit),
            "tan(1 + {}i) in {unit:?}",
            bound + 1
        );
        let within = gaussian(1, bound)
            .tangent(unit)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            (
                within.real().to_hexadecimal(),
                within.imaginary().to_hexadecimal()
            ),
            (
                in_radians.real().to_hexadecimal(),
                in_radians.imaginary().to_hexadecimal()
            ),
            "tan(1 + {bound}i) in {unit:?}"
        );
    }
}

/// Verifies: REQ-NUM-8. Technique: partition. Oracle: specification.
///
/// A real argument has no part that cancels: `tanh(10^7)` is one and
/// `tan` of a real angle of any size within the precision is answered.
#[test]
fn a_real_tangent_of_any_size_is_answered() {
    let real = Number::integer(DEFAULT_PRECISION, 10_000_000);
    let hyperbolic = real
        .hyperbolic_tangent()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(hyperbolic.real().to_f64(), 1.0);
    assert!(!hyperbolic.is_complex());
    assert!(real.tangent(AngleUnit::Radians).is_ok());
}

/// A complex number of the program's precision whose parts are powers of
/// two, `2^x` for each exponent and zero for none.
fn spread_parts(real: Option<i64>, imaginary: Option<i64>) -> atomos_multiprecision::Complex {
    use atomos_multiprecision::{Complex, Float};
    let part = |exponent: Option<i64>| {
        exponent.map_or_else(
            || Float::new(DEFAULT_PRECISION),
            |exponent| Float::power_of_two(DEFAULT_PRECISION, exponent),
        )
    };
    Complex::with_rounded_parts(DEFAULT_PRECISION, &part(real), &part(imaginary))
}

/// The binades of [`QUOTIENT_SPREAD`] as an exponent.
fn quotient_spread_bound() -> i64 {
    i64::try_from(QUOTIENT_SPREAD).unwrap_or(i64::MAX)
}

/// Verifies: REQ-NUM-8. Technique: partition. Oracle: specification.
///
/// The spread a complex quotient is bounded by follows MPC 1.3.1's own
/// branches (src/div.c): where both parts of the divisor are numbers other
/// than zero and the dividend is finite, MPC divides in its loop, and the
/// spread is the binades between the dividend's parts and twice those
/// between the divisor's -- a part of zero spreading nothing, operands
/// spread apart but each within itself spreading nothing; a divisor with
/// a part of zero, which MPC divides part by part, and a dividend of zero,
/// an infinity or NaN, which it answers at once, have none.
#[test]
fn the_quotient_s_spread_counts_the_divisor_twice_where_mpc_divides_in_its_loop() {
    use atomos_multiprecision::{Complex, Float};
    let binades = 1000;
    let one_plus_i = spread_parts(Some(0), Some(0));
    let cases = [
        (
            "(1 + i) / (2^e + i)",
            one_plus_i.clone(),
            spread_parts(Some(binades), Some(0)),
            Some(2000),
        ),
        (
            "(1 + i) / (1 + 2^-e i)",
            one_plus_i.clone(),
            spread_parts(Some(0), Some(-binades)),
            Some(2000),
        ),
        (
            "(1 + 2^-e i) / (1 + i)",
            spread_parts(Some(0), Some(-binades)),
            one_plus_i.clone(),
            Some(1000),
        ),
        (
            "(2^e + 2^-e i) / (2^e + i)",
            spread_parts(Some(binades), Some(-binades)),
            spread_parts(Some(binades), Some(0)),
            Some(4000),
        ),
        (
            "1 / (2^e + i)",
            spread_parts(Some(0), None),
            spread_parts(Some(binades), Some(0)),
            Some(2000),
        ),
        (
            "0 / (2^e + i)",
            spread_parts(None, None),
            spread_parts(Some(binades), Some(0)),
            None,
        ),
        (
            "2^e / (1 + i)",
            spread_parts(Some(binades), None),
            one_plus_i.clone(),
            Some(0),
        ),
        (
            "(1 + 2^-e i) / 2^e",
            spread_parts(Some(0), Some(-binades)),
            spread_parts(Some(binades), None),
            None,
        ),
        (
            "(1 + 2^-e i) / 2^e i",
            spread_parts(Some(0), Some(-binades)),
            spread_parts(None, Some(binades)),
            None,
        ),
        (
            "(inf + i) / (2^e + i)",
            Complex::with_rounded_parts(
                DEFAULT_PRECISION,
                &Float::from(f64::INFINITY),
                &Float::from(1u32),
            ),
            spread_parts(Some(binades), Some(0)),
            None,
        ),
        (
            "(1 + i) / (NaN + i)",
            one_plus_i,
            Complex::with_rounded_parts(
                DEFAULT_PRECISION,
                &Float::from(f64::NAN),
                &Float::from(1u32),
            ),
            None,
        ),
    ];
    for (name, dividend, divisor, expected) in cases {
        assert_eq!(quotient_spread(&dividend, &divisor), expected, "{name}");
    }
}

/// Verifies: REQ-NUM-8. Technique: boundary. Oracle: specification.
///
/// A complex quotient whose operands' parts spread beyond the bound MPC
/// 1.3.1 ends within the moment at (measurement 0233) is refused at once
/// as an operand too large -- by `/`, by a reciprocal, by a root of a
/// negative degree, by a negative power and by a complex logarithm to a
/// base, every way the Calculator asks MPC to divide -- and one at the
/// bound is answered,
/// correctly rounded: `(1 + i) / (1 + 2^-(s/2) i)` lies within
/// `2^-(s/2)` of `1 + i` in each part, so it is `1 + i` at the program's
/// precision. A divisor that is real or imaginary is divided part by part,
/// at once, whatever the dividend's spread.
#[test]
fn a_complex_quotient_beyond_the_spread_of_its_parts_is_refused_at_once() {
    let half = quotient_spread_bound() / 2;
    let too_large = Some((
        Kind::ResourceLimit,
        Text::of(text::OPERAND_TOO_LARGE).to_string(),
    ));
    let said = |outcome: Result<Number, Error>| {
        outcome
            .err()
            .map(|error| (error.kind, atomos_error::said(&error)))
    };
    let one_plus_i = Number::of_complex(spread_parts(Some(0), Some(0)));
    let within = Number::of_complex(spread_parts(Some(0), Some(-half)));
    let quotient = one_plus_i
        .divide(&within)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(quotient.equals(&gaussian(1, 1)), "{quotient:?}");
    let beyond = Number::of_complex(spread_parts(Some(0), Some(-half - 1)));
    assert_eq!(
        said(one_plus_i.divide(&beyond)),
        too_large,
        "a divisor's spread"
    );
    let spread_dividend = Number::of_complex(spread_parts(Some(0), Some(-2 * half - 1)));
    assert_eq!(
        said(spread_dividend.divide(&one_plus_i)),
        too_large,
        "a dividend's spread"
    );
    assert_eq!(said(beyond.reciprocal()), too_large, "a reciprocal");
    let mut budget = Budget::new(Limits::interactive());
    assert_eq!(
        said(beyond.root(-2, &mut budget)),
        too_large,
        "a root of a negative degree"
    );
    assert_eq!(
        said(beyond.power_integer(-3, &mut budget)),
        too_large,
        "a negative power"
    );
    let inverse = one_plus_i
        .power_integer(-1, &mut budget)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        inverse.equals(
            &gaussian(1, -1)
                .divide(&gaussian(2, 0))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        ),
        "{inverse:?}"
    );
    let far = Number::of_complex(spread_parts(Some(2 * half + 64), Some(0)));
    assert_eq!(
        said(far.logarithm(&gaussian(2, 1), &mut budget)),
        too_large,
        "a complex logarithm to a base"
    );
    let widest = Number::of_complex(spread_parts(Some(1 << 29), Some(-(1 << 29))));
    for divisor in [
        spread_parts(Some(1 << 29), None),
        spread_parts(None, Some(1 << 29)),
    ] {
        let divided = widest.divide(&Number::of_complex(divisor));
        assert!(divided.is_ok(), "{:?}", said(divided));
    }
}

/// Verifies: REQ-NUM-8. Technique: boundary. Oracle: specification.
///
/// A typed quotient whose divisor's parts lie `10^7` binades apart,
/// `(1 + i) / (2^(10^7) + i)`, is refused as an operand too large before
/// MPC is asked -- of the powers `Limits::interactive` admits, up to
/// `2^(10^9)`, the farthest took 111 s at 2,000 bits (archreview-r53) --
/// and one whose divisor is spread by a thousand binades is answered.
#[test]
fn a_typed_quotient_of_parts_far_apart_is_refused_before_mpc_divides_it() {
    assert_eq!(
        interactive_failure("(1+i)/(2^10000000+i)"),
        Some((
            Kind::ResourceLimit,
            Text::of(text::OPERAND_TOO_LARGE).to_string()
        ))
    );
    assert_eq!(interactive_failure("(1+i)/(2^1000+i)"), None);
}

/// [`ARGUMENT_SPREAD`] as an exponent.
fn argument_spread_bound() -> i64 {
    i64::try_from(ARGUMENT_SPREAD).unwrap_or(i64::MAX)
}

/// A number of the program's precision of parts `+-2^e`, each given as its
/// exponent and whether it is negative, none a zero part.
fn signed_parts(real: Option<(i64, bool)>, imaginary: Option<(i64, bool)>) -> Number {
    use atomos_multiprecision::{Complex, Float};
    let part = |part: Option<(i64, bool)>| {
        part.map_or_else(
            || Float::new(DEFAULT_PRECISION),
            |(exponent, negative)| {
                let magnitude = Float::power_of_two(DEFAULT_PRECISION, exponent);
                if negative { -magnitude } else { magnitude }
            },
        )
    };
    Number::of_complex(Complex::with_rounded_parts(
        DEFAULT_PRECISION,
        &part(real),
        &part(imaginary),
    ))
}

/// What `expression` evaluates to with the person's variable `z` set to
/// `z`, in radians at `z`'s precision and within the interactive budget,
/// and the evaluation's own time (`atomos_testkit::own_time`).
fn of_z(expression: &str, z: &Number) -> (Result<Number, Error>, Duration) {
    let mut variables = Variables::new();
    variables.set("z", z.clone());
    let functions = Functions::new();
    let units = Units::english();
    let environment = Environment {
        settings: Settings {
            angle: AngleUnit::Radians,
            precision: z.precision(),
            ..Settings::default()
        },
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let mut budget = Budget::new(Limits::interactive());
    own_time(|| {
        equation::evaluate(expression, &environment, None, &mut budget)
            .map(|evaluation| evaluation.value)
    })
}

/// A part's bits as MPFR writes them, to compare a value to the bit.
fn bits(part: &atomos_multiprecision::Float) -> String {
    part.to_hexadecimal()
}

/// Verifies: REQ-NUM-12. Technique: partition. Oracle: specification.
///
/// The spread of a complex argument's parts is the distance of their binary
/// exponents -- `2^e + i`, `1 + 2^-e i` and `-1 - 2^-e i` spread `e`
/// binades, `2^-e + 2^e i` twice as many, `3 + i` one, equal parts none --
/// and there is none where MPC takes a real or an imaginary number, or
/// answers at once: a part zero, an infinity or NaN.
#[test]
fn the_argument_s_spread_is_the_binades_between_its_parts() {
    use atomos_multiprecision::{Complex, Float};
    let binades = 1000;
    let cases = [
        ("2^e + i", spread_parts(Some(binades), Some(0)), Some(1000)),
        (
            "1 + 2^-e i",
            spread_parts(Some(0), Some(-binades)),
            Some(1000),
        ),
        (
            "-1 - 2^-e i",
            {
                let number = signed_parts(Some((0, true)), Some((-binades, true)));
                Complex::with_rounded_parts(DEFAULT_PRECISION, number.real(), number.imaginary())
            },
            Some(1000),
        ),
        (
            "2^-e + 2^e i",
            spread_parts(Some(-binades), Some(binades)),
            Some(2000),
        ),
        (
            "3 + i",
            Complex::with_rounded_parts(DEFAULT_PRECISION, &Float::from(3u32), &Float::from(1u32)),
            Some(1),
        ),
        (
            "2^e + 2^e i",
            spread_parts(Some(binades), Some(binades)),
            Some(0),
        ),
        ("2^e", spread_parts(Some(binades), None), None),
        ("2^-e i", spread_parts(None, Some(-binades)), None),
        ("0", spread_parts(None, None), None),
        (
            "inf + i",
            Complex::with_rounded_parts(
                DEFAULT_PRECISION,
                &Float::from(f64::INFINITY),
                &Float::from(1u32),
            ),
            None,
        ),
        (
            "1 + NaN i",
            Complex::with_rounded_parts(
                DEFAULT_PRECISION,
                &Float::from(1u32),
                &Float::from(f64::NAN),
            ),
            None,
        ),
    ];
    for (name, argument, expected) in cases {
        assert_eq!(argument_spread(&argument), expected, "{name}");
    }
}

/// A function of one complex argument the Calculator asks MPC, as a person
/// types it of the variable `z`, and the argument it is slow on, of parts
/// that lie `s` binades apart: each part's value at the program's precision
/// where `s` is [`ARGUMENT_SPREAD`].
struct SpreadCase {
    /// The expression of `z`.
    expression: &'static str,
    /// The argument whose parts lie `s` binades apart.
    argument: fn(i64) -> Number,
    /// Each part of the value at the spread `s`, to the nearest of the
    /// program's precision.
    value: fn(i64) -> (atomos_multiprecision::Float, atomos_multiprecision::Float),
}

/// `1 + 2^-s i`.
fn one_beside(spread: i64) -> Number {
    signed_parts(Some((0, false)), Some((-spread, false)))
}

/// `-1 + 2^-s i`.
fn minus_one_beside(spread: i64) -> Number {
    signed_parts(Some((0, true)), Some((-spread, false)))
}

/// `2^-s + i`.
fn beside_one(spread: i64) -> Number {
    signed_parts(Some((-spread, false)), Some((0, false)))
}

/// `2^s + i`.
fn far_from_one(spread: i64) -> Number {
    signed_parts(Some((spread, false)), Some((0, false)))
}

/// `2^s i`.
fn imaginary_far_from_one(spread: i64) -> Number {
    signed_parts(None, Some((spread, false)))
}

/// `2^e` at the program's precision.
fn two_to_the(exponent: i64) -> atomos_multiprecision::Float {
    atomos_multiprecision::Float::power_of_two(DEFAULT_PRECISION, exponent)
}

/// A real function of one, in radians, at a precision: the real part of
/// the Calculator's answer for the real argument one, which MPC takes as
/// MPFR's function of one, correctly rounded.
fn of_one(function: &str, precision: u32) -> atomos_multiprecision::Float {
    let (value, _) = of_z(function, &Number::integer(precision, 1));
    value
        .unwrap_or_else(|error| panic!("{function} of 1: {}", atomos_error::said(&error)))
        .real()
        .clone()
}

/// `1 / cos^2 1 = 1 + tan^2 1` to the nearest of the program's precision,
/// taken 128 bits wider first.
fn secant_squared_of_one() -> atomos_multiprecision::Float {
    let wide = DEFAULT_PRECISION + 128;
    let tangent = of_one("tan(z)", wide);
    atomos_multiprecision::Float::from(1u32)
        .sum(&tangent.product(&tangent, wide), wide)
        .rounded(DEFAULT_PRECISION)
}

/// The cases of [`each_function_of_an_argument_spread_beyond_the_bound_is_refused_and_at_it_answered`],
/// each part of the value the first terms of the function's series about
/// the argument, all further terms below `2^-s` of the part, which rounds
/// them away at the program's precision -- below `s`: `sqrt(1 + ei)` is
/// `1 + e^2/8 - ... + (e/2 - e^3/16 + ...) i`, so `(1, e/2)`; of `-1`,
/// `asin(-1 + d) = -pi/2 + sqrt(2d) (1 + d/12 + ...)`, so `asin(-1 + ei)`
/// is `(-pi/2, sqrt e)`; of `2^s + i`, `asinh` and `acosh` are `ln 2z`, the
/// inverse tangents `+-1/z` beside `pi/2`; of `2^s i` the inverse
/// tangent is `pi/2 + atanh(2^-s) i`, `atanh(2^-s) = 2^-s + 2^-3s / 3 +
/// ...`; a real function of one is the Calculator's of the real one,
/// MPFR's; and `e^z` is the power of `e` rounded, `e_p^(1 + ei) = e_p (cos
/// eL + i sin eL)` of `L = ln e_p`, whose product `e_p L` is taken 128 bits
/// wider and rounded.
fn spread_cases() -> impl Iterator<Item = SpreadCase> {
    spread_powers()
        .into_iter()
        .chain(spread_circular())
        .chain(spread_inverse())
}

/// The roots, powers and exponential of [`spread_cases`].
fn spread_powers() -> [SpreadCase; 8] {
    use atomos_multiprecision::Float;
    [
        SpreadCase {
            expression: "sqrt(z)",
            argument: one_beside,
            value: |s| (two_to_the(0), two_to_the(-s - 1)),
        },
        SpreadCase {
            expression: "\u{221b}z",
            argument: one_beside,
            value: |s| {
                let third = Float::from(3u32)
                    .rounded(DEFAULT_PRECISION)
                    .reciprocal(DEFAULT_PRECISION);
                (
                    two_to_the(0),
                    third.scaled_by_power_of_two(-s, DEFAULT_PRECISION),
                )
            },
        },
        SpreadCase {
            expression: "z^i",
            argument: one_beside,
            value: |s| (two_to_the(0), two_to_the(-2 * s - 1)),
        },
        SpreadCase {
            expression: "(1+i)^z",
            argument: one_beside,
            value: |_| (two_to_the(0), two_to_the(0)),
        },
        SpreadCase {
            expression: "e^z",
            argument: one_beside,
            value: |s| {
                let wide = DEFAULT_PRECISION + 128;
                let euler = Float::from(1u32).exponential(DEFAULT_PRECISION);
                let turned = euler
                    .product(&euler.natural_logarithm(wide), wide)
                    .rounded(DEFAULT_PRECISION);
                (euler, turned.scaled_by_power_of_two(-s, DEFAULT_PRECISION))
            },
        },
        SpreadCase {
            expression: "z^(5/2)",
            argument: one_beside,
            value: |s| {
                (
                    two_to_the(0),
                    Float::from(5u32)
                        .rounded(DEFAULT_PRECISION)
                        .scaled_by_power_of_two(-s - 1, DEFAULT_PRECISION),
                )
            },
        },
        SpreadCase {
            expression: "z\u{b3}",
            argument: one_beside,
            value: |s| {
                (
                    two_to_the(0),
                    Float::from(3u32)
                        .rounded(DEFAULT_PRECISION)
                        .scaled_by_power_of_two(-s, DEFAULT_PRECISION),
                )
            },
        },
        SpreadCase {
            expression: "z\u{207b}\u{b2}",
            argument: one_beside,
            value: |s| (two_to_the(0), -two_to_the(1 - s)),
        },
    ]
}

/// The circular and hyperbolic functions of [`spread_cases`].
fn spread_circular() -> [SpreadCase; 6] {
    [
        SpreadCase {
            expression: "sin(z)",
            argument: one_beside,
            value: |s| {
                (
                    of_one("sin(z)", DEFAULT_PRECISION),
                    of_one("cos(z)", DEFAULT_PRECISION)
                        .scaled_by_power_of_two(-s, DEFAULT_PRECISION),
                )
            },
        },
        SpreadCase {
            expression: "cos(z)",
            argument: one_beside,
            value: |s| {
                (
                    of_one("cos(z)", DEFAULT_PRECISION),
                    -of_one("sin(z)", DEFAULT_PRECISION)
                        .scaled_by_power_of_two(-s, DEFAULT_PRECISION),
                )
            },
        },
        SpreadCase {
            expression: "tan(z)",
            argument: one_beside,
            value: |s| {
                (
                    of_one("tan(z)", DEFAULT_PRECISION),
                    secant_squared_of_one().scaled_by_power_of_two(-s, DEFAULT_PRECISION),
                )
            },
        },
        SpreadCase {
            expression: "sinh(z)",
            argument: beside_one,
            value: |s| {
                (
                    of_one("cos(z)", DEFAULT_PRECISION)
                        .scaled_by_power_of_two(-s, DEFAULT_PRECISION),
                    of_one("sin(z)", DEFAULT_PRECISION),
                )
            },
        },
        SpreadCase {
            expression: "cosh(z)",
            argument: beside_one,
            value: |s| {
                (
                    of_one("cos(z)", DEFAULT_PRECISION),
                    of_one("sin(z)", DEFAULT_PRECISION)
                        .scaled_by_power_of_two(-s, DEFAULT_PRECISION),
                )
            },
        },
        SpreadCase {
            expression: "tanh(z)",
            argument: beside_one,
            value: |s| {
                (
                    secant_squared_of_one().scaled_by_power_of_two(-s, DEFAULT_PRECISION),
                    of_one("tan(z)", DEFAULT_PRECISION),
                )
            },
        },
    ]
}

/// The inverse circular and hyperbolic functions of [`spread_cases`].
fn spread_inverse() -> [SpreadCase; 7] {
    use atomos_multiprecision::Float;
    [
        SpreadCase {
            expression: "asin(z)",
            argument: minus_one_beside,
            value: |s| {
                (
                    -Float::pi(DEFAULT_PRECISION).scaled_by_power_of_two(-1, DEFAULT_PRECISION),
                    two_to_the(-s / 2),
                )
            },
        },
        SpreadCase {
            expression: "acos(z)",
            argument: minus_one_beside,
            value: |s| (Float::pi(DEFAULT_PRECISION), -two_to_the(-s / 2)),
        },
        SpreadCase {
            expression: "atan(z)",
            argument: far_from_one,
            value: |s| {
                (
                    Float::pi(DEFAULT_PRECISION).scaled_by_power_of_two(-1, DEFAULT_PRECISION),
                    two_to_the(-2 * s),
                )
            },
        },
        SpreadCase {
            expression: "atan(z)",
            argument: imaginary_far_from_one,
            value: |s| {
                (
                    Float::pi(DEFAULT_PRECISION).scaled_by_power_of_two(-1, DEFAULT_PRECISION),
                    two_to_the(-s),
                )
            },
        },
        SpreadCase {
            expression: "asinh(z)",
            argument: far_from_one,
            value: |s| {
                (
                    two_to_the(s + 1).natural_logarithm(DEFAULT_PRECISION),
                    two_to_the(-s),
                )
            },
        },
        SpreadCase {
            expression: "acosh(z)",
            argument: far_from_one,
            value: |s| {
                (
                    two_to_the(s + 1).natural_logarithm(DEFAULT_PRECISION),
                    two_to_the(-s),
                )
            },
        },
        SpreadCase {
            expression: "atanh(z)",
            argument: far_from_one,
            value: |s| {
                (
                    two_to_the(-s),
                    Float::pi(DEFAULT_PRECISION).scaled_by_power_of_two(-1, DEFAULT_PRECISION),
                )
            },
        },
    ]
}

/// Verifies: REQ-NUM-12. Technique: boundary. Oracle: reference.
///
/// Each function of one complex argument the Calculator asks MPC -- the
/// square and cube roots, a power of the argument and by it, the
/// exponential, a cube and a negative power, the circular and hyperbolic
/// functions and their inverses -- of an argument whose parts lie
/// [`ARGUMENT_SPREAD`] binades apart, in the shape it is slow on, answers
/// within the moment of its own time at the program's precision, each part
/// its value to the bit ([`spread_cases`]); one binade farther it is refused
/// as an operand too large, and so is the argument `2^28` binades apart --
/// far beyond the spreads at which one call of MPC took seconds --
/// within the moment too, as MPC is never asked.
#[test]
fn each_function_of_an_argument_spread_beyond_the_bound_is_refused_and_at_it_answered() {
    let bound = argument_spread_bound();
    let too_large = Some((
        Kind::ResourceLimit,
        Text::of(text::OPERAND_TOO_LARGE).to_string(),
    ));
    for case in spread_cases() {
        let expression = case.expression;
        let (answer, took) = of_z(expression, &(case.argument)(bound));
        let value = answer.unwrap_or_else(|error| {
            panic!("{expression} at the bound: {}", atomos_error::said(&error))
        });
        assert!(took < MOMENT, "{expression} at the bound took {took:?}");
        let (real, imaginary) = (case.value)(bound);
        assert_eq!(
            (bits(value.real()), bits(value.imaginary())),
            (bits(&real), bits(&imaginary)),
            "{expression} at the bound"
        );
        for spread in [bound + 1, 1 << 28] {
            let (answer, took) = of_z(expression, &(case.argument)(spread));
            assert_eq!(
                answer
                    .err()
                    .map(|error| (error.kind, atomos_error::said(&error))),
                too_large,
                "{expression} at {spread} binades"
            );
            assert!(
                took < MOMENT,
                "{expression} at {spread} binades took {took:?}"
            );
        }
    }
}

/// The variable that makes this binary the process of its own of
/// [`without_the_bound_a_call_beyond_it_outlasts_the_moment`].
const WITHOUT_THE_BOUND: &str = "ATOMOS_CALCULATOR_WITHOUT_THE_SPREAD_BOUND";

/// The argument a row of [`BEYOND_THE_BOUND`] asks, of the shaped one at
/// its precision: the shaped one itself, or an exponent made of its
/// imaginary part.
type Shaping = fn(&atomos_multiprecision::Complex, u32) -> atomos_multiprecision::Complex;

/// A row of [`BEYOND_THE_BOUND`]: the expression as the Calculator types
/// it, the call's name in [`CALCULATOR_COMPLEX_CALLS`] or
/// [`KEPT_MODULUS_POWERS`], the shape of [`spread_shapes`], the spread, the
/// precision, and the argument's [`Shaping`].
type Beyond = (&'static str, &'static str, &'static str, i64, u32, Shaping);

/// The shaped argument itself, as most rows of [`BEYOND_THE_BOUND`] ask it.
fn as_shaped(z: &atomos_multiprecision::Complex, _: u32) -> atomos_multiprecision::Complex {
    z.clone()
}

/// The exponent of the shaped argument's imaginary part `b` that keeps the
/// modulus of `(2i)^(a + bi)` near one ([`kept_exponent`]); the call
/// `2i-kept` of [`KEPT_MODULUS_POWERS`] makes the same of it.
fn kept_by_two_i(
    z: &atomos_multiprecision::Complex,
    precision: u32,
) -> atomos_multiprecision::Complex {
    kept_exponent(&two_i(precision), z.imaginary(), None, precision)
}

/// Calls the Calculator refuses before MPC is asked, each of which
/// outlasts the moment in MPC ([`Beyond`]).
///
/// - Beyond [`ARGUMENT_SPREAD`], one of each kind of MPC's loops -- a
///   power, a power by an integer, an inverse function, a circular one --
///   that took more than twice the moment in measurement 0233's amendment
///   of 2027-01-01 (run 3), at a precision where MPC works in little
///   memory: `sqrt(1 - 2^-32768 i)` at 2,000 bits 2.4 s, `(-1 - 2^-32768
///   i)^-2` at 2,000 bits 3.3 s, `acos(2^46336 + i)` at two bits 2.8 s,
///   `sin(1 - 2^-2097152 i)` at 200 bits 2.7 s; they lie well beyond the
///   bound, not one binade -- there a call takes about as long as at it,
///   within the moment -- and the refusal one binade beyond is
///   [`each_function_of_an_argument_spread_beyond_the_bound_is_refused_and_at_it_answered`]'s.
/// - archreview-r186's three at 2,000 bits, each past minutes or seconds
///   through the Calculator's model, its deadline not ending them:
///   `sqrt(1 + 2^-1000000 i)` no answer in 200 s, `(1 + 2^-1000000 i)^-2`
///   past 120 s, `asin(-1 + 2^-1000000 i)` 10.45 s.
/// - The inverse tangent of an imaginary number, beyond the same spread
///   above one: `atan(2^92672 i)` at 2,000 bits 3.7 s.
/// - `e^z` of a large imaginary part beyond [`TURN_BITS`]: `e^(1 +
///   2^65535 i)` at 2^16 bits, the largest `check_angle` admits there,
///   75 s in archreview-r186.
/// - A power of a base on an axis by an exponent that keeps its modulus
///   near one, beyond [`TURN_BITS`]: `(2i)^(a + 2^2048 i)` at 2^16 bits, a
///   turn of 2,051 integer bits, 4.1 s in run 6 (the review of mpcspread's
///   third fixes, finding 1).
const BEYOND_THE_BOUND: [Beyond; 10] = [
    (
        "sqrt(z)",
        "sqrt",
        "small-imaginary+-",
        32_768,
        2000,
        as_shaped,
    ),
    (
        "z\u{207b}\u{b2}",
        "inverse-square",
        "small-imaginary--",
        32_768,
        2000,
        as_shaped,
    ),
    ("acos(z)", "acos", "large-real++", 46_336, 2, as_shaped),
    (
        "sin(z)",
        "sin",
        "small-imaginary+-",
        2_097_152,
        200,
        as_shaped,
    ),
    (
        "sqrt(z)",
        "sqrt",
        "small-imaginary++",
        1_000_000,
        2000,
        as_shaped,
    ),
    (
        "z\u{207b}\u{b2}",
        "inverse-square",
        "small-imaginary++",
        1_000_000,
        2000,
        as_shaped,
    ),
    (
        "asin(z)",
        "asin",
        "small-imaginary-+",
        1_000_000,
        2000,
        as_shaped,
    ),
    (
        "atan(z)",
        "atan",
        "imaginary-alone+",
        92_672,
        2000,
        as_shaped,
    ),
    ("e^z", "exp", "large-imaginary++", 65_535, 65_536, as_shaped),
    (
        "(2i)^z",
        "2i-kept",
        "imaginary-alone+",
        2048,
        65_536,
        kept_by_two_i,
    ),
];

/// Verifies: REQ-NUM-12. Technique: boundary. Oracle: specification.
///
/// The bounds' breaker: each argument of [`BEYOND_THE_BOUND`], which the
/// Calculator refuses as too large, keeps one call of MPC -- the check
/// taken out, the crate's function asked directly -- past the moment of
/// its own time. Each case runs in a process of its own, with a GiB of
/// address space beyond what it maps and the minute of [`Timeout::Start`]
/// to end; there the call runs on a thread of its own, and the process
/// waits for it only until the moment of its own time has passed
/// (`atomos_testkit::own_time::Within`): a call that outlasts it -- some
/// run for minutes -- ends with the process.
#[test]
fn without_the_bound_a_call_beyond_it_outlasts_the_moment() {
    if let Some(case) = std::env::var_os(WITHOUT_THE_BOUND) {
        address_space::bound(1 << 30)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let index: usize = case
            .to_str()
            .and_then(|case| case.parse().ok())
            .unwrap_or_else(|| panic!("{WITHOUT_THE_BOUND} is no case: {case:?}"));
        let (expression, name, shape, spread, precision, shaping) = BEYOND_THE_BOUND[index];
        let (_, call) = CALCULATOR_COMPLEX_CALLS
            .into_iter()
            .chain(KEPT_MODULUS_POWERS)
            .find(|(candidate, _)| *candidate == name)
            .unwrap_or_else(|| panic!("no call {name}"));
        let argument = shaping(
            &shaped_argument(&named_shape(shape), spread, precision),
            precision,
        );
        let (answer, _) = of_z(expression, &Number::of_complex(argument.clone()));
        assert_eq!(
            answer.err().map(|error| error.kind),
            Some(Kind::ResourceLimit),
            "{expression} of {spread} binades at {precision} bits"
        );
        let (done, answered) = mpsc::channel();
        std::thread::spawn(move || {
            let (_, took) = own_time(|| std::hint::black_box(call(&argument, precision)));
            let _ = done.send(took);
        });
        // Bounded on the process's own time, which a loaded machine's run
        // queue does not spend (§5d rule 44): each receive waits at most the
        // moment, and the moment is looked at after each.
        let moment = Within::new(MOMENT);
        loop {
            if let Ok(took) = answered.recv_timeout(moment.bound()) {
                assert!(
                    took > MOMENT,
                    "{expression} of {spread} binades at {precision} bits took {took:?} in MPC"
                );
                break;
            }
            if moment.passed() {
                break;
            }
        }
        println!("outlasted the moment: {expression} of {spread} binades at {precision} bits");
        return;
    }
    for case in 0..BEYOND_THE_BOUND.len() {
        let output = address_space::alone(
            "without_the_bound_a_call_beyond_it_outlasts_the_moment",
            WITHOUT_THE_BOUND,
            case.to_string(),
            Timeout::Start,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && said.contains("outlasted the moment: "),
            "case {case}, {}: {said}",
            output.status
        );
    }
}

/// The expressions of `z` [`every_argument_the_bound_admits_answers_within_two_moments`]
/// asks: those of [`spread_cases`], the logarithm, both squares, and the
/// powers of a real base by the shaped argument, which [`TURN_BITS`] bounds
/// where its imaginary part is large. The powers of a base on an axis by an
/// exponent that keeps their modulus, which [`TURN_BITS`] bounds as well,
/// and whose turn set it, are
/// [`every_power_that_keeps_its_modulus_the_turn_admits_answers_within_two_moments`]'s:
/// no shaped argument keeps a modulus.
const ADMITTED_CALLS: [&str; 26] = [
    "sqrt(z)",
    "\u{221b}z",
    "z^i",
    "(1+i)^z",
    "e^z",
    "z\u{b3}",
    "z\u{207b}\u{b2}",
    "sin(z)",
    "cos(z)",
    "tan(z)",
    "sinh(z)",
    "cosh(z)",
    "tanh(z)",
    "asin(z)",
    "acos(z)",
    "atan(z)",
    "asinh(z)",
    "acosh(z)",
    "atanh(z)",
    "ln(z)",
    "z^2",
    "z\u{b2}",
    "z^(5/2)",
    "exp(z)",
    "2^z",
    "10^z",
];

proptest! {
    // 32 cases, not the tier's count: a case may keep MPC busy for most of
    // a second at 2^16 bits.
    #![proptest_config(atomos_testkit::properties::with_cases(32))]
    /// Verifies: REQ-NUM-12. Technique: property. Oracle: specification.
    ///
    /// Every argument the spread's bound admits -- of a shape of
    /// [`spread_shapes`], a part alone among them, and a spread up to
    /// [`ARGUMENT_SPREAD`] -- is answered or refused within twice the moment
    /// of its own time, the moment with room for a loaded machine's caches,
    /// each case on a thread of its own awaited for [`Timeout::Answer`] so
    /// that a call that never ends fails its case,
    /// at a precision from 2 to 2^16 bits a factor of `2^(1/4)` apart, by
    /// every function of [`ADMITTED_CALLS`]: the slowest call measured at
    /// the bound took 0.92 s, MPC's general power by a real exponent. The
    /// powers of a real base by a large imaginary part are drawn too, which
    /// [`TURN_BITS`] bounds beside the precision; those that keep their
    /// modulus are
    /// [`every_power_that_keeps_its_modulus_the_turn_admits_answers_within_two_moments`]'s.
    #[test]
    fn every_argument_the_bound_admits_answers_within_two_moments(
        call in 0..ADMITTED_CALLS.len(),
        shape in 0..spread_shapes().len(),
        spread in 1..=argument_spread_bound(),
        power in 1u32..=16,
        fraction in prop::sample::select(vec![1000u32, 1189, 1414, 1681]),
    ) {
        let expression = ADMITTED_CALLS[call];
        let precision = ((1u32 << power) * fraction / 1000).min(MAXIMUM_PRECISION);
        let shape = spread_shapes().swap_remove(shape);
        let name = shape.0.clone();
        // Each case on a thread of its own, its answer awaited for the
        // deadline of an answer, so that a call MPC never ends fails the
        // case rather than holding the run.
        let (done, answered) = mpsc::channel();
        std::thread::spawn(move || {
            let z = Number::of_complex(shaped_argument(&shape, spread, precision));
            let _ = done.send(of_z(expression, &z).1);
        });
        let took = answered.recv_timeout(Timeout::Answer.duration());
        prop_assert!(took.is_ok_and(|took| took < 2 * MOMENT), "{expression} of {name} at {spread} binades and {precision} bits took {took:?}");
    }
}

proptest! {
    // 64 cases: half or more are refused at once, and an admitted one keeps
    // MPC busy for half a second at most.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]
    /// Verifies: REQ-NUM-12. Technique: property. Oracle: specification.
    ///
    /// Every power of a base on an axis, `2i` or `-2`, by an exponent `a +
    /// bi` whose real part keeps the modulus near one ([`kept_exponent`]) --
    /// the class whose turn set [`TURN_BITS`], 0.40 to 0.49 s at the bound
    /// in measurement 0233's run 6 -- is answered, or refused as an operand
    /// too large, within twice the moment of its own time, each case on a
    /// thread of its own awaited for [`Timeout::Answer`]: of `b = +-2^s` at a
    /// precision `p` from 2^7 to 2^16 bits a factor of `2^(1/4)` apart, `s`
    /// from a sixteenth of the turn's bound at that precision, `TURN_BITS /
    /// p` integer bits, to 54 times it, a factor of `2^(1/4)` apart -- from
    /// 8 times it on, MPC took about 2 s and more at 2^16 bits in run 6 --
    /// and below the precision less 48 bits, where `a` keeps the modulus as
    /// run 6 measured it.
    #[test]
    fn every_power_that_keeps_its_modulus_the_turn_admits_answers_within_two_moments(
        on_the_imaginary_axis: bool,
        negative: bool,
        power in 7u32..=16,
        fraction in prop::sample::select(vec![1000u32, 1189, 1414, 1681]),
        octave in 0u32..=9,
        step in prop::sample::select(vec![1000i64, 1189, 1414, 1681]),
    ) {
        let precision = ((1u32 << power) * fraction / 1000).min(MAXIMUM_PRECISION);
        let turn_bound = i64::try_from(TURN_BITS).unwrap_or(i64::MAX) / i64::from(precision);
        let binades = (((turn_bound * step) << octave) / 16_000)
            .min(i64::from(precision) - 49)
            .max(1);
        let expression = if on_the_imaginary_axis { "(2i)^z" } else { "(-2)^z" };
        let (done, answered) = mpsc::channel();
        std::thread::spawn(move || {
            let base = if on_the_imaginary_axis { two_i(precision) } else { minus_two(precision) };
            let magnitude = atomos_multiprecision::Float::power_of_two(precision, binades);
            let imaginary = if negative { -magnitude } else { magnitude };
            let z = Number::of_complex(kept_exponent(&base, &imaginary, None, precision));
            let (answer, took) = of_z(expression, &z);
            let _ = done.send((refusal(answer), took));
        });
        let outcome = answered.recv_timeout(Timeout::Answer.duration());
        let too_large = limit(&Text::of(text::OPERAND_TOO_LARGE));
        prop_assert!(
            outcome.as_ref().is_ok_and(|(refused, took)| {
                refused.as_ref().is_none_or(|refused| *refused == too_large) && *took < 2 * MOMENT
            }),
            "{expression} of a kept modulus and {}2^{binades} i at {precision} bits: {outcome:?}",
            if negative { "-" } else { "" }
        );
    }
}

/// The base `2i` at the precision.
fn two_i(precision: u32) -> atomos_multiprecision::Complex {
    use atomos_multiprecision::{Complex, Float};
    Complex::from_parts(Float::new(precision), Float::from(2u32).rounded(precision))
}

/// The base `-2` at the precision.
fn minus_two(precision: u32) -> atomos_multiprecision::Complex {
    use atomos_multiprecision::{Complex, Float};
    Complex::from_real(-Float::from(2u32).rounded(precision))
}

/// Verifies: REQ-NUM-12. Technique: partition. Oracle: specification.
///
/// What the spread does not slow is never refused for it: the logarithm,
/// whose real part the crate takes by a loop of its own (decision 0131's
/// amendment of 2026-12-29), of `1 + 2^-(2^28) i` is `(2^-(2^29+1),
/// 2^-(2^28))` within the moment; its square, which MPC's power by an
/// integer takes as a product, is `1 + 2^-(2^28 - 1) i` however it is typed
/// -- as a superscript writes it or as `z^2`, which is a power by an integer
/// too, not MPC's general power by the float two that the spread slows;
/// its power by one is itself, and its reciprocal, which MPC divides, is
/// answered up to the quotient's bound;
/// and the inverse tangent of a real number, `2^(2^28)`, and of an
/// imaginary one below one, `2^-(2^28) i`, are answered within the moment.
#[test]
fn what_the_spread_does_not_slow_is_answered_at_any_spread() {
    let far = 1i64 << 28;
    let argument = one_beside(far);
    // The reciprocal is a quotient, bounded as one: of `1 + 2^-(2^20) i`, a
    // quotient spread of 2^21, it is `(1, -2^-(2^20))`.
    let near = 1i64 << 20;
    for (expression, argument, real, imaginary) in [
        (
            "ln(z)",
            &argument,
            two_to_the(-2 * far - 1),
            two_to_the(-far),
        ),
        ("z\u{b2}", &argument, two_to_the(0), two_to_the(1 - far)),
        ("z^2", &argument, two_to_the(0), two_to_the(1 - far)),
        ("z\u{b9}", &argument, two_to_the(0), two_to_the(-far)),
        (
            "z\u{207b}\u{b9}",
            &one_beside(near),
            two_to_the(0),
            -two_to_the(-near),
        ),
    ] {
        let (answer, took) = of_z(expression, argument);
        let value =
            answer.unwrap_or_else(|error| panic!("{expression}: {}", atomos_error::said(&error)));
        assert!(took < MOMENT, "{expression} took {took:?}");
        assert_eq!(
            (bits(value.real()), bits(value.imaginary())),
            (bits(&real), bits(&imaginary)),
            "{expression}"
        );
    }
    for (name, argument) in [
        ("atan(2^(2^28))", signed_parts(Some((far, false)), None)),
        ("atan(2^-(2^28) i)", signed_parts(None, Some((-far, false)))),
    ] {
        let (answer, took) = of_z("atan(z)", &argument);
        assert!(answer.is_ok(), "{name}");
        assert!(took < MOMENT, "{name} took {took:?}");
    }
}

/// A shape of [`spread_shapes`] by its name.
fn named_shape(name: &str) -> SpreadShape {
    spread_shapes()
        .into_iter()
        .find(|candidate| candidate.0 == name)
        .unwrap_or_else(|| panic!("no shape {name}"))
}

/// The kind and the words of an evaluation's refusal; none of an answer.
fn refusal(answer: Result<Number, Error>) -> Option<(Kind, String)> {
    answer
        .err()
        .map(|error| (error.kind, atomos_error::said(&error)))
}

/// A resource limit said in `words`, as [`refusal`] gives it.
fn limit(words: &Text) -> (Kind, String) {
    (Kind::ResourceLimit, words.to_string())
}

/// Verifies: REQ-NUM-12. Technique: boundary. Oracle: specification.
///
/// The power `z^w` whose modulus stays within the range MPC computes it in is
/// bounded by its turn, the integer bits of `Im(w ln z)`, beside the
/// precision ([`TURN_BITS`]): at 2^16 bits, a turn of 128 bits is answered
/// within the moment and one of 129 refused as an operand too large within
/// it too -- `e^(1 + 2^127 i)` and `e^(1 + 2^129 i)` of `ln e` about one,
/// `2^(1 + 2^128 i)` and `2^(1 + 2^129 i)` of `ln 2` about 0.69,
/// `10^(-2^126 i)` and `10^(-2^127 i)` of `ln 10` about 2.3 -- as is
/// archreview-r186's `e^(1 + 2^65535 i)`. A base just off the axis, `e +
/// 2^-8000 i`, is held the same: `(e + 2^-8000 i)^(1 + 2^16 i)` is answered
/// within the moment, and `(e + 2^-8000 i)^(1 + 2^129 i)` refused as an
/// operand too large -- at `2^127 i` it is not, but as an exponent too
/// large, a power MPC would misround. A power whose modulus lies beyond
/// that range is not refused for its turn: `(-2)^(2^46336 i)`, of modulus
/// `e^(-pi 2^46336)`, and `(1 + 2i)^(1 + 2^513 i)` are said to underflow
/// within the moment.
#[test]
fn a_real_base_s_power_by_a_large_imaginary_part_is_bounded_beside_the_precision() {
    let precision = 1 << 16;
    // A turn of `TURN_BITS / precision` bits, 128 at 2^16 bits, and one more.
    assert_eq!(TURN_BITS / u64::from(precision), 128);
    let too_large = Some(limit(&Text::of(text::OPERAND_TOO_LARGE)));
    let cases = [
        ("e^z", "large-imaginary++", 127, 129),
        ("2^z", "large-imaginary++", 128, 129),
        ("10^z", "imaginary-alone-", 126, 127),
    ];
    for (expression, name, within, beyond) in cases {
        let z = Number::of_complex(shaped_argument(&named_shape(name), within, precision));
        let (answer, took) = of_z(expression, &z);
        assert!(
            answer.is_ok(),
            "{expression} of {name} at {within}: {answer:?}"
        );
        assert!(
            took < MOMENT,
            "{expression} of {name} at {within} took {took:?}"
        );
        for beyond in [beyond, i64::from(precision) - 1] {
            let z = Number::of_complex(shaped_argument(&named_shape(name), beyond, precision));
            let (answer, took) = of_z(expression, &z);
            assert_eq!(
                refusal(answer),
                too_large,
                "{expression} of {name} at {beyond}"
            );
            assert!(
                took < MOMENT,
                "{expression} of {name} at {beyond} took {took:?}"
            );
        }
    }
    let turned = |part: i64| {
        Number::of_complex(shaped_argument(
            &named_shape("large-imaginary++"),
            part,
            precision,
        ))
    };
    let near_the_axis = "(e + 2^-8000 i)^z";
    let (answer, took) = of_z(near_the_axis, &turned(16));
    assert!(answer.is_ok(), "{near_the_axis} of 1 + 2^16 i: {answer:?}");
    assert!(took < MOMENT, "{near_the_axis} of 1 + 2^16 i took {took:?}");
    let misrounded = Some(limit(&Text::of(text::EXPONENT_TOO_LARGE)));
    for (part, expected) in [(127, &misrounded), (129, &too_large)] {
        let (answer, took) = of_z(near_the_axis, &turned(part));
        assert_eq!(
            &refusal(answer),
            expected,
            "{near_the_axis} of 1 + 2^{part} i"
        );
        assert!(
            took < MOMENT,
            "{near_the_axis} of 1 + 2^{part} i took {took:?}"
        );
    }
    let beyond_the_range = [
        (
            "(-2)^z",
            Number::of_complex(shaped_argument(
                &named_shape("imaginary-alone+"),
                46_336,
                precision,
            )),
        ),
        ("(1 + 2i)^z", turned(513)),
    ];
    for (expression, z) in beyond_the_range {
        let (answer, took) = of_z(expression, &z);
        assert_eq!(
            answer.err().map(|error| error.kind),
            Some(Kind::Mathematical),
            "{expression} beyond the range"
        );
        assert!(took < MOMENT, "{expression} beyond the range took {took:?}");
    }
}

/// Verifies: REQ-NUM-12. Technique: boundary. Oracle: specification.
///
/// The power of a base on another axis by an exponent whose real part
/// cancels `b arg z` -- the modulus near one, the turn `b (arg^2 z + ln^2
/// |z|) / ln |z|` ([`kept_exponent`]) -- is bounded by its turn as a real
/// base's is ([`TURN_BITS`]; the review of mpcspread's second fixes, finding
/// 1): at 2^16 bits `(2i)^(a + 2^125 i)`, of a turn of `4.25 2^125`, 128
/// bits, and `(-2)^(a + 2^124 i)`, of `14.9 2^124`, are answered within the
/// moment, and a binade beyond, refused as an operand too large within it.
#[test]
fn a_power_whose_real_part_keeps_its_modulus_is_bounded_by_its_turn() {
    use atomos_multiprecision::Float;
    let precision = 1 << 16;
    let bases = [
        ("(2i)^z", two_i(precision), 125),
        ("(-2)^z", minus_two(precision), 124),
    ];
    for (expression, base, within) in bases {
        for (part, expected) in [
            (within, None),
            (within + 1, Some(limit(&Text::of(text::OPERAND_TOO_LARGE)))),
        ] {
            let imaginary = Float::power_of_two(precision, part);
            let z = Number::of_complex(kept_exponent(&base, &imaginary, None, precision));
            let (answer, took) = of_z(expression, &z);
            assert_eq!(
                refusal(answer),
                expected,
                "{expression} of a kept modulus and 2^{part} i"
            );
            assert!(
                took < MOMENT,
                "{expression} of a kept modulus and 2^{part} i took {took:?}"
            );
        }
    }
}

/// Verifies: REQ-NUM-1. Technique: boundary, partition. Oracle: specification.
///
/// A power MPC would misround is refused rather than answered wrong: of
/// `z = 1 + 2^-40 i`, within `2^-40` of the unit circle, `z^(2^18 - 1/2)`
/// is answered and `z^(2^18 + 1/2)` and `z^(1/2 + 2^18 i)` are refused as an
/// exponent too large, which `Complex::power` leaves unanswered (roadmap
/// M12.128), where an integer exponent of that size is not; below `2^18` a
/// power that is exact is answered exactly, `(3 + 4i)^(3/2) = 2 + 11i`; and a
/// base on an axis, whose powers MPC misrounded none of (decision 0131's
/// amendment of 2027-01-01) -- `2`, `(1 + 2^-40) i` and `-1 - 2^-40` -- is
/// never refused for it.
#[test]
fn a_power_mpc_would_misround_is_refused_as_an_exponent_too_large() {
    let too_large = Some((
        Kind::ResourceLimit,
        Text::of(text::EXPONENT_TOO_LARGE).to_string(),
    ));
    let z = one_beside(40);
    for expression in ["z^(2^18 - 1/2)", "z^(2^18 - 1)", "z^(2^18)"] {
        let (answer, took) = of_z(expression, &z);
        assert!(answer.is_ok(), "{expression}: {answer:?}");
        assert!(took < MOMENT, "{expression} took {took:?}");
    }
    for expression in ["z^(2^18 + 1/2)", "z^(1/2 + 2^18 i)", "z^(-2^18 - 1/2)"] {
        let (answer, took) = of_z(expression, &z);
        assert_eq!(
            answer
                .err()
                .map(|error| (error.kind, atomos_error::said(&error))),
            too_large,
            "{expression}"
        );
        assert!(took < MOMENT, "{expression} took {took:?}");
    }
    let (answer, _) = of_z("(3+4i)^(3/2)", &z);
    let value =
        answer.unwrap_or_else(|error| panic!("(3+4i)^(3/2): {}", atomos_error::said(&error)));
    assert_eq!(
        (value.real().to_f64(), value.imaginary().to_f64()),
        (2.0, 11.0)
    );
    for expression in [
        "2^(2^18 + 1/2)",
        "(i + 2^-40 i)^(2^18 + 1/2)",
        "(-1 - 2^-40)^(2^18 + 1/2)",
    ] {
        let (answer, took) = of_z(expression, &z);
        assert!(answer.is_ok(), "{expression}: {answer:?}");
        assert!(took < MOMENT, "{expression} took {took:?}");
    }
}

/// Verifies: REQ-NUM-9. Technique: boundary. Oracle: specification.
///
/// `gcd` and `lcm` take a step for each argument they fold in, so a budget
/// that ends -- as a cancel request ends it -- stops the fold within one
/// argument: of ten arguments, a budget of five steps is spent inside the
/// fold, and one of eleven, one step the check and one each argument, is
/// enough.
#[test]
fn a_fold_over_the_arguments_takes_a_step_for_each() {
    let arguments: Vec<Number> = (1..=10)
        .map(|value| Number::integer(DEFAULT_PRECISION, value))
        .collect();
    let folds: [Fold; 2] = [
        Number::greatest_common_divisor,
        Number::least_common_multiple,
    ];
    for fold in folds {
        let mut short = Budget::new(Limits {
            steps: 5,
            ..Limits::interactive()
        });
        assert_eq!(
            fold(&arguments, &mut short).err().map(|error| error.kind),
            Some(Kind::ResourceLimit)
        );
        assert_eq!(short.steps(), 6);
        let mut enough = Budget::new(Limits {
            steps: 11,
            ..Limits::interactive()
        });
        assert!(fold(&arguments, &mut enough).is_ok());
        assert_eq!(enough.steps(), 11);
    }
    let cancel = Arc::new(AtomicBool::new(true));
    let mut cancelled = Budget::new(Limits::interactive()).cancelled_by(cancel);
    assert!(Number::least_common_multiple(&arguments, &mut cancelled).is_err());
}

/// Verifies: REQ-NUM-8. Technique: boundary. Oracle: exact arithmetic.
///
/// A combination too large to be held exactly, of operands no larger than
/// [`EXACT_LOG_FACTORIAL`], is taken at the highest precision through the
/// logarithms of the exact factorials -- where MPFR's log-gamma took tens
/// of seconds a call (measurement 0233) -- and is within 2^-(p - 32) of
/// the exact coefficient: three logarithms near 2^24, each rounded once,
/// lose fewer than 32 bits to the exponential.
#[test]
fn a_combination_on_the_float_path_at_the_highest_precision_is_near_the_exact_one() {
    use atomos_multiprecision::{Float, Integer};
    let precision = MAXIMUM_PRECISION;
    let total = i64::from(EXACT_LOG_FACTORIAL);
    let combination = Number::integer(precision, total)
        .combination(
            &Number::integer(precision, total / 2),
            &mut Budget::new(Limits::interactive()),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let exact = Float::with_integer(
        precision,
        &Integer::from(EXACT_LOG_FACTORIAL)
            .binomial(EXACT_LOG_FACTORIAL / 2)
            .unwrap_or_default(),
    );
    let relative = combination
        .real()
        .difference(&exact, precision)
        .quotient(&exact, precision)
        .absolute(precision);
    assert!(combination.exact().is_none() && !combination.is_complex());
    assert!(relative < Float::power_of_two(precision, 32 - i64::from(precision)));
}

/// The seconds one call took, and its result kept from the optimiser.
fn timed<T>(call: impl FnOnce() -> T) -> f64 {
    let start = Instant::now();
    let result = call();
    let seconds = start.elapsed().as_secs_f64();
    drop(std::hint::black_box(result));
    seconds
}

/// The precisions the program evaluates at, from MPFR's least to the
/// settings' most (`number::MAXIMUM_PRECISION`).
const MEASURED_PRECISIONS: [u32; 7] = [2, 53, 200, 2000, 8192, 32_768, 65_536];

/// How long one call of MPC's complex tangent and hyperbolic tangent takes
/// at each precision as the part it is slow on grows -- the imaginary part
/// of `tan(x + y i)`, the real part of `tanh(y + x i)` -- for two real
/// parts: MPC 1.3.1's Ziv loop grows its precision by log2(p) + 7 bits a
/// round while that part cancels (mpc-1.3.1 src/tan.c), in one call no
/// cancel flag reaches. A row ends after its first call beyond four
/// seconds, so that the run ends. The bound of `number::trig` is set from
/// what it prints (the measurement's record).
///
/// Verifies: REQ-NUM-8. Technique: boundary. Oracle: specification.
#[test]
#[ignore = "a measurement: run it with --ignored when the MPC the Calculator links changes"]
fn the_complex_tangent_s_time_grows_with_the_part_it_cancels_in() {
    use atomos_multiprecision::{Complex, Float};
    let parts: [u64; 12] = [
        100, 1_000, 3_000, 10_000, 30_000, 60_000, 100_000, 200_000, 300_000, 500_000, 1_000_000,
        10_000_000,
    ];
    for (name, hyperbolic) in [("tan", false), ("tanh", true)] {
        for real in [Float::from(1u32), Float::power_of_two(64, -20)] {
            for precision in MEASURED_PRECISIONS {
                for part in parts {
                    let large = Float::from(part).rounded(precision);
                    let small = real.rounded(precision);
                    let seconds = if hyperbolic {
                        let argument = Complex::with_rounded_parts(precision, &large, &small);
                        timed(|| argument.hyperbolic_tangent(precision))
                    } else {
                        let argument = Complex::with_rounded_parts(precision, &small, &large);
                        timed(|| argument.tangent(precision))
                    };
                    println!(
                        "MEASURED {name} other={} precision={precision} part={part} seconds={seconds:.4}",
                        real.to_f64()
                    );
                    if seconds > 4.0 {
                        break;
                    }
                }
            }
        }
    }
}

/// The shapes of a complex quotient `z / w` whose time is measured: a
/// name, and the binary exponents of `z`'s real and imaginary parts and of
/// `w`'s -- `2^x` for each, `None` a zero part -- laid out so that the
/// spread [`quotient_spread`] measures is the one asked, `s`: spread over
/// the divisor's parts (`divisor`, `divisor-small`, `reciprocal`, each
/// counting twice), over the dividend's (`dividend`, `dividend-large`),
/// over both (`both`), over the divisor's beside a dividend spread by
/// 3,000 binades (`archreview-r43`, the shape that ran past a minute), and
/// between the two operands but within neither (`apart`, whose spread is
/// none, `s` the binades between them).
type QuotientShape = (&'static str, fn(i64) -> [Option<i64>; 4]);

/// The shapes [`the_complex_quotient_s_time_grows_with_the_spread_of_its_parts`]
/// measures.
const QUOTIENT_SHAPES: [QuotientShape; 8] = [
    ("divisor", |s| [Some(0), Some(0), Some(s / 2), Some(0)]),
    ("divisor-small", |s| {
        [Some(0), Some(0), Some(0), Some(-s / 2)]
    }),
    ("reciprocal", |s| [Some(0), None, Some(s / 2), Some(0)]),
    ("dividend", |s| [Some(0), Some(-s), Some(0), Some(0)]),
    ("dividend-large", |s| [Some(s), Some(0), Some(0), Some(0)]),
    ("both", |s| [Some(0), Some(-s / 3), Some(s / 3), Some(0)]),
    ("archreview-r43", |s| {
        [Some(0), Some(-3000), Some((s - 3000).max(0) / 2), Some(0)]
    }),
    ("apart", |s| [Some(s), None, Some(0), Some(0)]),
];

/// How long one call of MPC's complex quotient takes at each precision as
/// the spread of its operands' parts grows, [`quotient_spread`]'s measure:
/// MPC 1.3.1's `mpc_div` (src/div.c) widens its working precision by half
/// each round until `mpfr_can_round` decides each part's rounding toward
/// zero at one bit more than asked, which takes about as many bits as the
/// exact quotient's part lies close to a float of that precision -- here a
/// power of two, as close as the parts lie apart -- in one call no cancel
/// flag reaches. The spreads go from 2^4 binades to 2^31, past the most
/// `Limits::interactive` lets a number reach, `2^(10^9)` beside one; a row
/// ends after its first call beyond four seconds, so that the run ends.
/// [`QUOTIENT_SPREAD`] is set from what it prints (measurement 0233).
///
/// Verifies: REQ-NUM-8. Technique: boundary. Oracle: specification.
#[test]
#[ignore = "a measurement: run it with --ignored when the MPC the Calculator links changes"]
fn the_complex_quotient_s_time_grows_with_the_spread_of_its_parts() {
    use atomos_multiprecision::{Complex, Float};
    let part = |precision: u32, exponent: Option<i64>| {
        exponent.map_or_else(
            || Float::new(precision),
            |exponent| Float::power_of_two(precision, exponent),
        )
    };
    let spreads = (4..=31).map(|bits| 1i64 << bits);
    for (name, shape) in QUOTIENT_SHAPES {
        for precision in [2, 53, 2000, 8192, 65_536] {
            for asked in spreads.clone() {
                let [a, b, c, d] = shape(asked).map(|exponent| part(precision, exponent));
                let dividend = Complex::with_rounded_parts(precision, &a, &b);
                let divisor = Complex::with_rounded_parts(precision, &c, &d);
                let spread = quotient_spread(&dividend, &divisor)
                    .map_or_else(|| "none".to_owned(), |spread| spread.to_string());
                let seconds = timed(|| dividend.quotient(&divisor, precision));
                println!(
                    "MEASURED quotient shape={name} precision={precision} asked={asked} spread={spread} seconds={seconds:.4}"
                );
                if seconds > 4.0 {
                    break;
                }
            }
        }
    }
}

/// A complex function of the crate the Calculator calls, by name; none where
/// it leaves the value unanswered, as the power does where MPC misrounds.
type ComplexFunction = (
    &'static str,
    fn(&atomos_multiprecision::Complex, u32) -> Option<atomos_multiprecision::Complex>,
);

/// Every call into MPC the Calculator makes of one complex argument, as
/// `Number` makes it: each function by name, the exponential as the power
/// of `e` rounded to the precision (`Number::euler`'s, as `exp` and `e^z`
/// take it), a root as the power by the reciprocal of its degree
/// (`Number::root`), a power of a spread base and of a spread exponent, the
/// square by MPC's general power of the float 2 -- which set
/// [`ARGUMENT_SPREAD`], and which `Number::power` asks now only of an
/// exponent that is inexact and rounds to two, `z^2` as typed being a power
/// by an integer -- the integer powers MPC takes itself
/// (`Number::power_integer`), a product, and the modulus and the argument;
/// a power none where the crate leaves it unanswered, as MPC misrounds it.
const CALCULATOR_COMPLEX_CALLS: [ComplexFunction; 25] = [
    ("ln", |z, precision| Some(z.natural_logarithm(precision))),
    ("exp", |z, precision| {
        use atomos_multiprecision::{Complex, Float};
        Complex::from_real(Float::from(1u32).exponential(precision)).power(z, precision)
    }),
    ("sin", |z, precision| Some(z.sine(precision))),
    ("cos", |z, precision| Some(z.cosine(precision))),
    ("tan", |z, precision| Some(z.tangent(precision))),
    ("asin", |z, precision| Some(z.inverse_sine(precision))),
    ("acos", |z, precision| Some(z.inverse_cosine(precision))),
    ("atan", |z, precision| Some(z.inverse_tangent(precision))),
    ("sinh", |z, precision| Some(z.hyperbolic_sine(precision))),
    ("cosh", |z, precision| Some(z.hyperbolic_cosine(precision))),
    ("tanh", |z, precision| Some(z.hyperbolic_tangent(precision))),
    ("asinh", |z, precision| {
        Some(z.inverse_hyperbolic_sine(precision))
    }),
    ("acosh", |z, precision| {
        Some(z.inverse_hyperbolic_cosine(precision))
    }),
    ("atanh", |z, precision| {
        Some(z.inverse_hyperbolic_tangent(precision))
    }),
    ("sqrt", |z, precision| {
        z.power_by_real(
            &atomos_multiprecision::Float::power_of_two(2, -1),
            precision,
        )
    }),
    ("cbrt", |z, precision| {
        let third = atomos_multiprecision::Float::from(3u32)
            .rounded(precision)
            .reciprocal(precision);
        z.power_by_real(&third, precision)
    }),
    ("power-base", |z, precision| {
        z.power(&spread_parts(None, Some(0)), precision)
    }),
    ("power-exponent", |z, precision| {
        spread_parts(Some(0), Some(0)).power(z, precision)
    }),
    ("power-two", |z, precision| {
        z.power(&spread_parts(Some(1), None), precision)
    }),
    ("square", |z, precision| {
        Some(z.power_by_integer(2, precision))
    }),
    ("cube", |z, precision| {
        Some(z.power_by_integer(3, precision))
    }),
    ("inverse-square", |z, precision| {
        Some(z.power_by_integer(-2, precision))
    }),
    ("product", |z, precision| Some(z.product(z, precision))),
    ("abs", |z, precision| {
        Some(atomos_multiprecision::Complex::from_real(
            z.absolute(precision),
        ))
    }),
    ("arg", |z, precision| {
        Some(atomos_multiprecision::Complex::from_real(
            z.argument(precision),
        ))
    }),
];

/// The shapes of an argument whose parts lie `s` binades apart: one part
/// `+-1`, the other `+-2^s` or `+-2^-s`, in each of the four quadrants --
/// MPC's loops are not symmetric where the functions are: `asin(-1 + 2^-N
/// i)` took 39 s at `N = 10^6` and 64 bits (decision 0131's amendment of
/// 2026-12-27) where `asin(1 + 2^-N i)` answers at once -- and beside them
/// a part `+-2^s` alone, the other zero, which has no spread: what such an
/// argument costs is the size of its part, an angle MPFR reduces, not the
/// spread. A name, the binary exponent of each part in units of `s` (none
/// a zero part), and whether each part is negative.
type SpreadShape = (String, [Option<i64>; 2], [bool; 2]);

/// The twenty shapes [`the_complex_functions_time_over_the_spread_of_their_argument`]
/// measures: the spread part large or small, real or imaginary, in each
/// quadrant; and a large real or imaginary part alone, of either sign.
fn spread_shapes() -> Vec<SpreadShape> {
    let mut shapes = Vec::new();
    for (name, exponents) in [
        ("large-real", [Some(1), Some(0)]),
        ("large-imaginary", [Some(0), Some(1)]),
        ("small-real", [Some(-1), Some(0)]),
        ("small-imaginary", [Some(0), Some(-1)]),
    ] {
        for (quadrant, negative) in [
            ("++", [false, false]),
            ("-+", [true, false]),
            ("+-", [false, true]),
            ("--", [true, true]),
        ] {
            shapes.push((format!("{name}{quadrant}"), exponents, negative));
        }
    }
    for (name, exponents) in [
        ("real-alone", [Some(1), None]),
        ("imaginary-alone", [None, Some(1)]),
    ] {
        for (sign, negative) in [("+", false), ("-", true)] {
            shapes.push((format!("{name}{sign}"), exponents, [negative, negative]));
        }
    }
    shapes
}

/// The spreads measured: `2^(k/2)` binades rounded down, from `2^4` to
/// `2^29` -- past the `2^(10^9)` beside one `Limits::interactive` lets a
/// number reach -- so that a threshold is placed within a factor of
/// `\u{221a}2`.
fn measured_spreads() -> Vec<i64> {
    (8..=58)
        .map(|k: u32| {
            let power = 1i64 << (k / 2);
            if k % 2 == 0 { power } else { power * 181 / 128 }
        })
        .collect()
}

/// An argument of the shape at the spread and precision: each part `+-2^(e
/// s)` of its exponent `e` in units of the spread `s`, or zero.
fn shaped_argument(
    shape: &SpreadShape,
    spread: i64,
    precision: u32,
) -> atomos_multiprecision::Complex {
    use atomos_multiprecision::{Complex, Float};
    let (_, exponents, negative) = shape;
    let part = |exponent: Option<i64>, negative: bool| {
        let magnitude = exponent.map_or_else(
            || Float::new(precision),
            |exponent| Float::power_of_two(precision, exponent * spread),
        );
        if negative { -magnitude } else { magnitude }
    };
    Complex::with_rounded_parts(
        precision,
        &part(exponents[0], negative[0]),
        &part(exponents[1], negative[1]),
    )
}

/// Times each row -- a function of [`CALCULATOR_COMPLEX_CALLS`], a shape of
/// `shapes` and a precision -- at each spread of `spreads` in turn, on the
/// processor time of the thread that calls it, the time the budget's own
/// deadline counts ([`Budget::within_own_time`]); one `MEASURED` line a call,
/// said by `say`, with whether the call answered. A row ends after its first
/// call beyond four seconds, so that the run ends; the rows run on sixteen
/// threads, each call timed on its own.
fn measure_rows(
    calls: &[ComplexFunction],
    shapes: &[SpreadShape],
    precisions: &[u32],
    spreads: &[i64],
    admitted: &(dyn Fn(i64, u32) -> bool + Sync),
    say: &(dyn Fn(&str) + Sync),
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let rows: Vec<(usize, usize, u32)> = (0..calls.len())
        .flat_map(|function| {
            (0..shapes.len()).flat_map(move |shape| {
                precisions
                    .iter()
                    .map(move |&precision| (function, shape, precision))
            })
        })
        .collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                // Ordering: Relaxed -- each row is taken once; the rows are
                // read-only and published before the threads start.
                while let Some(&(function, shape, precision)) =
                    rows.get(next.fetch_add(1, Ordering::Relaxed))
                {
                    let (name, call) = calls[function];
                    let shape = &shapes[shape];
                    for &spread in spreads {
                        if !admitted(spread, precision) {
                            continue;
                        }
                        let argument = shaped_argument(shape, spread, precision);
                        let before = thread_time();
                        let result = call(&argument, precision);
                        let seconds = thread_time().saturating_sub(before).as_secs_f64();
                        let answered = std::hint::black_box(result).is_some();
                        say(&format!(
                            "MEASURED function={name} shape={} precision={precision} spread={spread} seconds={seconds:.4} answered={answered}",
                            shape.0
                        ));
                        if seconds > 4.0 {
                            break;
                        }
                    }
                }
            });
        }
    });
}

/// How long one call of each complex function the Calculator asks of MPC
/// takes as the parts of its argument lie farther apart, in every shape of
/// [`spread_shapes`], at the precisions from 2 to 2^16 bits of
/// [`MEASURED_PRECISIONS`] ([`measure_rows`]): whether it ends its loop
/// only where the parts' spread says, as the quotient does, and what a part
/// alone costs beside it. `budget::ARGUMENT_SPREAD` is set from what it
/// prints (measurement 0233, its amendment of 2027-01-01).
///
/// Verifies: REQ-NUM-12. Technique: boundary. Oracle: specification.
#[test]
#[ignore = "a measurement: run it with --ignored when the MPC the Calculator links changes"]
fn the_complex_functions_time_over_the_spread_of_their_argument() {
    measure_rows(
        &CALCULATOR_COMPLEX_CALLS,
        &spread_shapes(),
        &MEASURED_PRECISIONS,
        &measured_spreads(),
        &|_, _| true,
        &|line| println!("{line}"),
    );
}

/// How long one call of each complex function the Calculator asks of MPC takes
/// at half [`ARGUMENT_SPREAD`], at it and a factor of `\u{221a}2` beyond it, in
/// each shape of a spread (the first sixteen of [`spread_shapes`]), at the
/// precisions from 2 to 2^16 bits a factor of `2^(1/4)` apart, rounded down
/// ([`measure_rows`]): that no precision between those of
/// [`the_complex_functions_time_over_the_spread_of_their_argument`] is slower
/// at the bound (measurement 0233, its amendment of 2027-01-01).
///
/// Verifies: REQ-NUM-12. Technique: boundary. Oracle: specification.
#[test]
#[ignore = "a measurement: run it with --ignored when the MPC the Calculator links changes"]
fn the_complex_functions_time_at_the_spread_s_bound_over_every_precision() {
    let bound = argument_spread_bound();
    let shapes: Vec<SpreadShape> = spread_shapes().into_iter().take(16).collect();
    measure_rows(
        &CALCULATOR_COMPLEX_CALLS,
        &shapes,
        &every_precision(),
        &[bound / 2, bound, bound * 181 / 128],
        &|_, _| true,
        &|line| println!("{line}"),
    );
}

/// The precisions from 2 to 2^16 bits a factor of about `2^(1/4)` apart:
/// `2^(k/4)` rounded down, its fractional powers of two to four digits,
/// each once -- 58 of them.
fn every_precision() -> Vec<u32> {
    let mut precisions: Vec<u32> = (1..=16)
        .flat_map(|power: u32| {
            [1000, 1189, 1414, 1681].map(|fraction: u32| (1u32 << power) * fraction / 1000)
        })
        .filter(|&precision| precision <= 1 << 16)
        .collect();
    precisions.dedup();
    precisions
}

/// The powers of a real base by a complex exponent the Calculator asks of
/// MPC, as `Number::power` asks them: `e^z` (the power of `e` rounded, as
/// `exp` and `e^` take it), `2^z`, `10^z`, `(-2)^z` and `(1/2)^z`.
const REAL_BASE_POWERS: [ComplexFunction; 5] = [
    CALCULATOR_COMPLEX_CALLS[1],
    ("two", |z, precision| {
        use atomos_multiprecision::{Complex, Float};
        Complex::from_real(Float::from(2u32).rounded(precision)).power(z, precision)
    }),
    ("ten", |z, precision| {
        use atomos_multiprecision::{Complex, Float};
        Complex::from_real(Float::from(10u32).rounded(precision)).power(z, precision)
    }),
    ("minus-two", |z, precision| {
        minus_two(precision).power(z, precision)
    }),
    ("half", |z, precision| {
        use atomos_multiprecision::{Complex, Float};
        Complex::from_real(Float::power_of_two(precision, -1)).power(z, precision)
    }),
];

/// The same powers of bases off the real axis: `e + 2^-64 i` and `e +
/// 2^-8000 i` just off it, whose modulus stays as moderate and whose turn
/// as large as a real base's; `1 + 2i`, an argument above one radian; `-2 +
/// 2^-64 i` beside the negative axis; and `2i` on the imaginary axis.
const OFF_THE_AXIS_POWERS: [ComplexFunction; 5] = [
    ("e-and-2^-64i", |z, precision| {
        use atomos_multiprecision::{Complex, Float};
        let euler = Float::from(1u32).exponential(precision);
        Complex::from_parts(euler, Float::power_of_two(precision, -64)).power(z, precision)
    }),
    ("e-and-2^-8000i", |z, precision| {
        use atomos_multiprecision::{Complex, Float};
        let euler = Float::from(1u32).exponential(precision);
        Complex::from_parts(euler, Float::power_of_two(precision, -8000)).power(z, precision)
    }),
    ("one-and-2i", |z, precision| {
        use atomos_multiprecision::{Complex, Float};
        Complex::from_parts(
            Float::from(1u32).rounded(precision),
            Float::from(2u32).rounded(precision),
        )
        .power(z, precision)
    }),
    ("minus-two-and-2^-64i", |z, precision| {
        use atomos_multiprecision::{Complex, Float};
        Complex::from_parts(
            -Float::from(2u32).rounded(precision),
            Float::power_of_two(precision, -64),
        )
        .power(z, precision)
    }),
    ("2i", |z, precision| two_i(precision).power(z, precision)),
];

/// How long one call of a power of a real base by an exponent of a large
/// imaginary part takes ([`REAL_BASE_POWERS`]), and of a base off the real
/// axis ([`OFF_THE_AXIS_POWERS`]), of the exponents `+-1 +-
/// 2^s i` and `+-2^s i` of [`spread_shapes`], at the precisions of
/// [`every_precision`], at every `s = 2^(k/2)` from 16 to 2^20 that
/// `number::check_angle` admits -- `2^s` of `s + 1` integer bits within the
/// precision ([`measure_rows`]): where `e^z`'s time grows with that part and
/// the precision rather than the spread, the bound on them both
/// (`budget::TURN_BITS`; measurement 0233, its amendment of 2027-01-01).
///
/// Verifies: REQ-NUM-12. Technique: boundary. Oracle: specification.
#[test]
#[ignore = "a measurement: run it with --ignored when the MPC the Calculator links changes"]
fn the_power_of_a_real_base_times_over_its_exponent_s_imaginary_part() {
    let shapes: Vec<SpreadShape> = spread_shapes()
        .into_iter()
        .filter(|shape| {
            shape.0.starts_with("large-imaginary") || shape.0.starts_with("imaginary-alone")
        })
        .collect();
    let spreads: Vec<i64> = (8..=40u32)
        .map(|k: u32| {
            let power = 1i64 << (k / 2);
            if k % 2 == 0 { power } else { power * 181 / 128 }
        })
        .collect();
    let calls: Vec<ComplexFunction> = REAL_BASE_POWERS
        .into_iter()
        .chain(OFF_THE_AXIS_POWERS)
        .collect();
    measure_rows(
        &calls,
        &shapes,
        &every_precision(),
        &spreads,
        &|spread, precision| spread < i64::from(precision),
        &|line| println!("{line}"),
    );
}

/// The exponent `a + bi` of the imaginary part `b` whose real part `a` puts
/// `Re(w ln z) = a ln |z| - b arg z` of `base` at `2^target`, or at zero of
/// none -- `a = (Re + b arg z) / ln |z|` at 64 bits beyond the precision,
/// rounded to it -- so that the modulus of `base^(a + bi)` stays within the
/// range, or lies just beyond it, however far the power turns.
fn kept_exponent(
    base: &atomos_multiprecision::Complex,
    imaginary: &atomos_multiprecision::Float,
    target: Option<i64>,
    precision: u32,
) -> atomos_multiprecision::Complex {
    use atomos_multiprecision::{Complex, Float};
    let working = precision + 64;
    let logarithm = base.absolute(working).natural_logarithm(working);
    let scale = target.map_or_else(
        || Float::new(working),
        |target| Float::power_of_two(working, target),
    );
    let real = scale
        .sum(
            &imaginary.product(&base.argument(working), working),
            working,
        )
        .quotient(&logarithm, working)
        .rounded(precision);
    Complex::from_parts(real, imaginary.rounded(precision))
}

/// `base^(a + bi)` of `b`, the imaginary part of `z`, by [`kept_exponent`].
fn kept_power(
    base: &atomos_multiprecision::Complex,
    z: &atomos_multiprecision::Complex,
    target: Option<i64>,
    precision: u32,
) -> Option<atomos_multiprecision::Complex> {
    base.power(
        &kept_exponent(base, z.imaginary(), target, precision),
        precision,
    )
}

/// `(1 + 2^-40)` at the precision, or at 48 bits where it is fewer, which
/// holds it.
fn one_and_2_to_the_minus_40(precision: u32) -> atomos_multiprecision::Float {
    use atomos_multiprecision::Float;
    let bits = precision.max(48);
    Float::from(1u32).sum(&Float::power_of_two(bits, -40), bits)
}

/// The powers of a base on an axis MPC takes by its general way, `2i`,
/// `-2`, `(1 + 2^-40) i` and `-1 - 2^-40`, by an exponent whose real part
/// keeps `Re(w ln z)` at zero -- the modulus near one, the turn as large as
/// `b` makes it, `2^s` times `(arg^2 z + ln^2 |z|) / ln |z|`: about 4.3,
/// 15, 2^41 and 2^43 -- and at `2^32`, just beyond the range ([`kept_power`]).
const KEPT_MODULUS_POWERS: [ComplexFunction; 8] = [
    ("2i-kept", |z, precision| {
        kept_power(&two_i(precision), z, None, precision)
    }),
    ("2i-beyond", |z, precision| {
        kept_power(&two_i(precision), z, Some(32), precision)
    }),
    ("minus-two-kept", |z, precision| {
        kept_power(&minus_two(precision), z, None, precision)
    }),
    ("minus-two-beyond", |z, precision| {
        kept_power(&minus_two(precision), z, Some(32), precision)
    }),
    ("i-and-2^-40i-kept", |z, precision| {
        use atomos_multiprecision::{Complex, Float};
        let base = Complex::from_parts(Float::new(precision), one_and_2_to_the_minus_40(precision));
        kept_power(&base, z, None, precision)
    }),
    ("i-and-2^-40i-beyond", |z, precision| {
        use atomos_multiprecision::{Complex, Float};
        let base = Complex::from_parts(Float::new(precision), one_and_2_to_the_minus_40(precision));
        kept_power(&base, z, Some(32), precision)
    }),
    ("minus-one-and-2^-40-kept", |z, precision| {
        use atomos_multiprecision::Complex;
        let base = Complex::from_real(-one_and_2_to_the_minus_40(precision));
        kept_power(&base, z, None, precision)
    }),
    ("minus-one-and-2^-40-beyond", |z, precision| {
        use atomos_multiprecision::Complex;
        let base = Complex::from_real(-one_and_2_to_the_minus_40(precision));
        kept_power(&base, z, Some(32), precision)
    }),
];

/// How long one call of a power of a base on an axis takes by an exponent
/// whose real part keeps the modulus within the range ([`KEPT_MODULUS_POWERS`]),
/// of `b = +-2^s` of [`spread_shapes`]' parts alone, at the precisions of
/// [`every_precision`], at every `s = 2^(k/2)` from 16 to 2^20 whose real
/// part, some 43 binades above `b` at most, the precision holds
/// ([`measure_rows`]): whether the turn of `w ln z` slows it where the
/// modulus does not overflow or underflow at once, as `number::check_turn`
/// counts it (`budget::TURN_BITS`; measurement 0233, its amendment of
/// 2027-01-01, run 6).
///
/// Verifies: REQ-NUM-12. Technique: boundary. Oracle: specification.
#[test]
#[ignore = "a measurement: run it with --ignored when the MPC the Calculator links changes"]
fn the_power_of_an_axis_base_times_over_the_turn_of_an_exponent_that_keeps_its_modulus() {
    let shapes: Vec<SpreadShape> = spread_shapes()
        .into_iter()
        .filter(|shape| shape.0.starts_with("imaginary-alone"))
        .collect();
    let spreads: Vec<i64> = (8..=40u32)
        .map(|k: u32| {
            let power = 1i64 << (k / 2);
            if k % 2 == 0 { power } else { power * 181 / 128 }
        })
        .collect();
    measure_rows(
        &KEPT_MODULUS_POWERS,
        &shapes,
        &every_precision(),
        &spreads,
        &|spread, precision| spread + 48 < i64::from(precision),
        &|line| println!("{line}"),
    );
}

/// How long the logarithm of a factorial takes, cold, as `ncr` and `npr`
/// ask it on their float path (`number::stats`) -- each call on a thread of
/// its own, as the program evaluates every expression on one, so that
/// MPFR's caches of Bernoulli numbers are built again each time -- both
/// as MPFR's `lgamma(k + 1)` and as the logarithm of the exact factorial
/// `ln(k!)` -- and, for the factorial of a real number, MPFR's `gamma` of
/// `k + 3/2` -- at each precision as `k` grows. Each row goes from the
/// largest `k` down and ends after its first call beyond ten seconds.
///
/// Verifies: REQ-NUM-8. Technique: boundary. Oracle: specification.
#[test]
#[ignore = "a measurement: run it with --ignored when the MPFR the Calculator links changes"]
fn the_logarithm_of_a_factorial_s_time_grows_with_its_argument_and_precision() {
    use atomos_multiprecision::{Float, Integer};
    let exponents: [i64; 14] = [8192, 1024, 256, 64, 40, 27, 20, 18, 16, 14, 12, 10, 8, 4];
    for way in ["lgamma", "ln-factorial", "gamma"] {
        for precision in [2000, 8192, 16_384, 32_768, 65_536] {
            for exponent in exponents {
                if way != "lgamma" && exponent > 20 {
                    continue;
                }
                let seconds = std::thread::spawn(move || {
                    let argument =
                        Float::power_of_two(precision, exponent).sum(&Float::from(1u32), precision);
                    if way == "lgamma" {
                        timed(|| argument.logarithm_of_absolute_gamma(precision))
                    } else if way == "gamma" {
                        let half = argument.sum(&Float::power_of_two(64, -1), precision);
                        timed(|| half.gamma(precision))
                    } else {
                        let k = u32::try_from(1i64 << exponent).unwrap_or(u32::MAX);
                        timed(|| {
                            Float::with_integer(
                                precision,
                                &Integer::factorial(k).unwrap_or_default(),
                            )
                            .natural_logarithm(precision)
                        })
                    }
                })
                .join()
                .unwrap_or(f64::NAN);
                println!(
                    "MEASURED {way} precision={precision} argument=2^{exponent}+1 seconds={seconds:.4}"
                );
                if seconds > 10.0 {
                    break;
                }
            }
        }
    }
}
