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
    Budget, EXACT_LOG_FACTORIAL, Limits, QUOTIENT_SPREAD, STACK_BYTES, TANGENT_PART,
};
use atomos_calculator_model::equation::{
    self, ENGLISH_KEYWORDS, Effect, Environment, Evaluation, Settings,
};
use atomos_calculator_model::error::{Error, Kind};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::{
    AngleUnit, DEFAULT_PRECISION, MAXIMUM_PRECISION, Number, quotient_spread,
};
use atomos_calculator_model::text::{self, Text};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use atomos_testkit::own_time::own_time;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_programs::address_space;
use atomos_testkit_programs::budget::held::thread_time;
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
                assert!(took < Duration::from_secs(1), "{expression} took {took:?}");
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

/// A complex function of the crate the Calculator calls, by name.
type ComplexFunction = (
    &'static str,
    fn(&atomos_multiprecision::Complex, u32) -> atomos_multiprecision::Complex,
);

/// How long one call of each other complex function of MPC the Calculator
/// calls takes at 2,000 bits of an argument whose parts lie far apart --
/// `2^e + i` and `1 + 2^-e i` -- as `e` grows to 2^29: whether any other
/// function ends its loop only where the parts' spread says, as the
/// quotient does. A row ends after its first call beyond four seconds.
/// What it prints is in measurement 0233.
///
/// Verifies: REQ-NUM-8. Technique: boundary. Oracle: specification.
#[test]
#[ignore = "a measurement: run it with --ignored when the MPC the Calculator links changes"]
fn the_other_complex_functions_time_over_the_spread_of_their_argument() {
    use atomos_multiprecision::Complex;
    let functions: [ComplexFunction; 14] = [
        ("ln", Complex::natural_logarithm),
        ("exp", Complex::exponential),
        ("sin", Complex::sine),
        ("cos", Complex::cosine),
        ("asin", Complex::inverse_sine),
        ("acos", Complex::inverse_cosine),
        ("atan", Complex::inverse_tangent),
        ("sinh", Complex::hyperbolic_sine),
        ("cosh", Complex::hyperbolic_cosine),
        ("asinh", Complex::inverse_hyperbolic_sine),
        ("acosh", Complex::inverse_hyperbolic_cosine),
        ("atanh", Complex::inverse_hyperbolic_tangent),
        ("sqrt", |z, precision| {
            z.power_by_real(
                &atomos_multiprecision::Float::power_of_two(2, -1),
                precision,
            )
        }),
        ("power-i", |z, precision| {
            z.power(&spread_parts(None, Some(0)), precision)
        }),
    ];
    let precision = DEFAULT_PRECISION;
    for (name, function) in functions {
        for (shape, large) in [("large-real", true), ("small-imaginary", false)] {
            for bits in 4..=29 {
                let binades = 1i64 << bits;
                let argument = if large {
                    spread_parts(Some(binades), Some(0))
                } else {
                    spread_parts(Some(0), Some(-binades))
                };
                let seconds = timed(|| function(&argument, precision));
                println!(
                    "MEASURED function={name} shape={shape} precision={precision} spread={binades} seconds={seconds:.4}"
                );
                if seconds > 4.0 {
                    break;
                }
            }
        }
    }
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
