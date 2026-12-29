// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The answers the shell's search asks of the Calculator (decision 0262;
//! research central-search §4.2 and §5; roadmap M22.52): a calculation or
//! a conversion of units typed into the search, answered by the engine
//! under the search's budget ([`Limits::search`], upstream's
//! `EvaluationBudget.for_search`) in a helper of its own, confined, that
//! is kept running while questions come -- GNOME Calculator's
//! `search-provider.vala` ran `gnome-calculator --solve` for each, a
//! process unconfined.
//!
//! - [`question`] and [`answer`] are the two messages of the channel
//!   between the Calculator and its helper, one datagram each, read by
//!   their one reader, which every message that does not read is refused
//!   by;
//! - [`answered`] is the helper's work, the one engine's evaluation, so
//!   that the search and the Calculator's window evaluate alike;
//! - [`answerer`] is the Calculator's side: the helper started, asked
//!   within a deadline, and ended and started again where it does not
//!   answer in it.
//!
//! No algebra is asked (no CAS in search, research §5): the helper links
//! the engine alone, never Giac. A unit is named by its English symbol in
//! a search, the conversion's words "in" and "to" alike: the helper is
//! confined, and opens no catalogue of the person's language.

pub mod answer;
pub mod answerer;
pub mod question;

use std::time::{Duration, Instant};

use crate::budget::{Budget, Limits};
use crate::equation::{self, ENGLISH_KEYWORDS, Environment, Settings};
use crate::error::Error;
use crate::functions::Functions;
use crate::serialiser::{Format, Serialiser};
use crate::units::Units;
use crate::variables::Variables;
use answer::Answer;
use question::Question;

/// The time one question is answered in at most: research central-search
/// §4.2's tier of answers, 30 ms (GNOME's, 50 ms). A question past it is
/// answered [`Answer::None`] with the kind `TimedOut`.
pub const BUDGET: Duration = Duration::from_millis(30);

/// The digits of a fraction an answer is written with at most: the
/// Calculator's own default.
pub const TRAILING_DIGITS: usize = 9;

/// The engine's answer to `question` by `deadline`: its value written in
/// the automatic format with the person's radix; or none, with the kind of
/// why -- an expression that does not evaluate, one that ran out of its
/// budget or its time, and one whose value is the expression itself, a
/// number written out, which answers nothing the person did not type.
#[must_use]
pub fn answered(question: &Question, deadline: Instant) -> Answer {
    evaluated(question, deadline).unwrap_or_else(|error| Answer::None(error.kind))
}

/// The answer to `question` by `deadline`, or the engine's error.
fn evaluated(question: &Question, deadline: Instant) -> Result<Answer, Error> {
    let units = Units::english();
    let (variables, functions) = (Variables::new(), Functions::new());
    let environment = Environment {
        settings: Settings::default(),
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let mut budget = Budget::new(Limits::search()).until(deadline);
    let evaluation = equation::evaluate(question.expression(), &environment, None, &mut budget)?;
    let serialiser = Serialiser {
        radix: question.radix(),
        representation_base: evaluation.representation_base,
        ..Serialiser::new(Format::Automatic, 10, TRAILING_DIGITS)
    };
    let written = serialiser.write(&evaluation.value, &mut budget)?;
    Ok(if written == bare(question.expression()) {
        Answer::Echo
    } else {
        Answer::Value(written)
    })
}

/// `expression` without white space, as a number is written.
fn bare(expression: &str) -> String {
    expression.chars().filter(|c| !c.is_whitespace()).collect()
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::{Answer, Question, answered, bare};
    use crate::error::Kind;

    /// The answer to `expression` with the radix `radix`, an answer's time to
    /// spare.
    fn answer(expression: &str, radix: char) -> Answer {
        let question = Question::new(expression, radix)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        answered(&question, Instant::now() + Timeout::Answer.duration())
    }

    /// Verifies: R21.6. Technique: partition (a calculation, a conversion,
    /// a radix of the person's, a number written out, an expression of no
    /// value, a unit pair that does not convert). Oracle: specification
    /// (the arithmetic; the unit definitions' exact factors: an inch is
    /// 2.54 cm; GNOME Calculator's error kinds).
    #[test]
    fn the_engine_answers_a_calculation_and_a_conversion_and_nothing_else() {
        assert_eq!(answer("2+2", '.'), Answer::Value("4".to_owned()));
        assert_eq!(
            answer("1 inch in cm", '.'),
            Answer::Value("2.54".to_owned())
        );
        assert_eq!(answer("1/4", ','), Answer::Value("0,25".to_owned()));
        assert_eq!(answer(" 42 ", '.'), Answer::Echo);
        assert_eq!(answer("2+", '.'), Answer::None(Kind::Invalid));
        assert_eq!(
            answer("wellbeing", '.'),
            Answer::None(Kind::UnknownVariable)
        );
        assert_eq!(
            answer("1 meter in second", '.'),
            Answer::None(Kind::UnknownConversion)
        );
    }

    /// Verifies: R21.6. Technique: boundary (a deadline passed, a power
    /// past the search's bound). Oracle: specification (`Limits::search`,
    /// upstream's `for_search`; the budget's deadline).
    #[test]
    fn the_search_s_budget_and_deadline_bound_an_answer() {
        let question = Question::new("2^1000000", '.')
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(
            answered(&question, Instant::now() + Timeout::Answer.duration()),
            Answer::None(Kind::ResourceLimit)
        ));
        let question = Question::new("2+2", '.')
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            answered(&question, Instant::now()),
            Answer::None(Kind::TimedOut)
        );
    }

    /// Verifies: R21.6. Technique: partition (spaces and a tab between and
    /// around digits). Oracle: specification (a number is written without
    /// white space).
    #[test]
    fn a_number_is_bare_of_white_space() {
        assert_eq!(bare(" 1 000\t"), "1000");
    }
}
