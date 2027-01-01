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
//!   within a wait counted from when it can answer -- its start in no
//!   question's wait --, and ended and started again where, ready, it
//!   does not answer in it.
//!
//! No algebra is asked (no CAS in search, research §5): the helper links
//! the engine alone, never Giac. A unit is named by its English symbol in
//! a search, the conversion's words "in" and "to" alike: the helper is
//! confined, and opens no catalogue of the person's language.

pub mod answer;
pub mod answerer;
pub mod question;

use std::time::Duration;

use crate::budget::{Budget, Limits};
use crate::equation::{self, ENGLISH_KEYWORDS, Environment, Settings};
use crate::error::Error;
use crate::functions::Functions;
use crate::serialiser::{Format, Serialiser};
use crate::units::Units;
use crate::variables::Variables;
use answer::Answer;
use question::Question;

/// The work one question is answered in at most: research central-search
/// §4.2's tier of answers, 30 ms (GNOME's, 50 ms), of the answering
/// thread's own processor time. A question past it is answered
/// [`Answer::None`] with the kind `TimedOut`. Counted on the clock, it
/// left "2 + 3" unanswered wherever the machine's load kept the helper from
/// a processor for 30 ms -- in 3 of 400 runs of the provider's test, at
/// five busy loops a processor (chancereds4, 2026-12-28). The clock is the
/// Calculator's front's to bound, by its wait; the work is the question's.
pub const BUDGET: Duration = Duration::from_millis(30);

/// How long the Calculator waits for a question's answer once the helper
/// can answer it ([`answerer::Bounds`]): a quarter of the shell's second
/// (decision 0262 point 6), so that a ready helper that does not answer is
/// ended, and the section said empty, well before the shell gives up on
/// the provider. A ready helper's question is 0.1 to 0.2 ms of its work,
/// and came back within 217 ms on the clock beside six busy loops a
/// processor (measurement 0554).
pub const WAIT: Duration = Duration::from_millis(250);

/// How long after a question came its answer is still shown, given the
/// shell's `deadline` for a provider's answer (decision 0262 point 6): the
/// deadline less one [`WAIT`], which is left to the call's way to the
/// Calculator and its answer's way back. The one rule both the search's
/// front and measurement 0554 bound a question by.
#[must_use]
pub const fn shown(deadline: Duration) -> Duration {
    deadline.saturating_sub(WAIT)
}

/// The digits of a fraction an answer is written with at most: the
/// Calculator's own default.
pub const TRAILING_DIGITS: usize = 9;

/// The engine's answer to `question` within `work` of the calling thread's
/// own processor time: its value written in the automatic format with the
/// person's radix; or none, with the kind of why -- an expression that
/// does not evaluate, one that ran out of its budget or its time, and one
/// whose value is the expression itself, a number written out, which
/// answers nothing the person did not type.
#[must_use]
pub fn answered(question: &Question, work: Duration) -> Answer {
    evaluated(question, work).unwrap_or_else(|error| Answer::None(error.kind))
}

/// The budget a question of the search is evaluated under: the search's
/// limits ([`Limits::search`]) and `work` of the answering thread's own
/// processor time ([`Budget::within_own_time`]), made on that thread.
#[must_use]
pub fn budget(work: Duration) -> Budget {
    Budget::new(Limits::search()).within_own_time(work)
}

/// The answer to `question` within `work`, or the engine's error.
fn evaluated(question: &Question, work: Duration) -> Result<Answer, Error> {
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
    let mut budget = budget(work);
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
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{Answer, Question, WAIT, answered, bare, shown};
    use crate::error::Kind;

    /// Verifies: R21.6 (the shell's deadline). Technique: boundary (the
    /// shell's second, a deadline no longer than the wait, none). Oracle:
    /// specification (decision 0262 point 6: the deadline less one wait,
    /// left to the call's way back; nothing where no wait is left).
    #[test]
    fn what_is_shown_is_the_shell_s_deadline_less_one_wait() {
        assert_eq!(shown(WAIT * 4), WAIT * 3);
        assert_eq!(shown(WAIT), Duration::ZERO);
        assert_eq!(shown(Duration::ZERO), Duration::ZERO);
    }

    /// The answer to `expression` with the radix `radix`, an answer's time to
    /// spare.
    fn answer(expression: &str, radix: char) -> Answer {
        let question = Question::new(expression, radix)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        answered(&question, Timeout::Answer.duration())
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
            answered(&question, Timeout::Answer.duration()),
            Answer::None(Kind::ResourceLimit)
        ));
        let question = Question::new("2+2", '.')
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            answered(&question, Duration::ZERO),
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
