// SPDX-License-Identifier: GPL-3.0-or-later

//! What a solve does with the display: GNOME Calculator 51.1's
//! lib/math-equation.vala, `solve`, `look_for_answer`,
//! `repeat_last_operation`, `factorize` and `clear`. Upstream has no test of
//! them; each test here derives its expectation from the upstream lines it
//! cites. A job runs where the test runs it, as the program's thread would.

use atomos_calculator_model::budget::Limits;
use atomos_calculator_model::editor::{Editor, NumberMode};
use atomos_calculator_model::equation::{ENGLISH_KEYWORDS, Effect, Settings};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::{Number, RandomStream};
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_calculator_model::session::{Finished, Job, Outcome, Session};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use proptest::prelude::*;

/// A session on an empty display in the C locale's way of writing numbers.
fn idle_session() -> Session {
    let editor = Editor::new(
        Settings::default(),
        Serialiser::new(Format::Automatic, 10, 9),
    );
    Session::new(editor)
}

/// A session whose display shows `text`, its digits grouped with commas
/// where `grouped` says.
fn session_showing(text: &str, grouped: bool) -> Session {
    let mut serialiser = Serialiser::new(Format::Automatic, 10, 9);
    serialiser.separator = ',';
    serialiser.show_separators = grouped;
    let mut session = Session::new(Editor::new(Settings::default(), serialiser));
    session.editor_mut().set(text);
    session
}

/// The job `=` starts, without variables or functions of the person's,
/// its `rand` drawing from a stream seeded from the kernel's randomness as
/// the program's.
fn equals_job(session: &mut Session) -> Option<Job> {
    session
        .solve(
            &Variables::new(),
            &Functions::new(),
            &Units::english(),
            ENGLISH_KEYWORDS,
            RandomStream::from_system,
        )
        .expect("the kernel's randomness")
}

/// Presses `=` and runs every job it leads to, as the program would; what
/// the last job finished with.
fn pressed_equals(session: &mut Session) -> Finished {
    let mut finished = Finished::default();
    let mut job = equals_job(session);
    while let Some(running) = job {
        finished = session.finish(running.run());
        job = finished.job.take();
    }
    finished
}

/// The status line in English, empty where it is.
fn status_line(session: &Session) -> String {
    session
        .editor()
        .status()
        .map_or_else(String::new, ToString::to_string)
}

/// An outcome as `Debug` writes it, which says why a job stopped.
fn outcome_said(outcome: &Outcome) -> String {
    format!("{outcome:?}")
}

#[test]
fn solving_shows_the_answer_and_its_history_entry() {
    // math-equation.vala:1349-1381 and :837-869.
    let mut session = session_showing("1+2", false);
    let finished = pressed_equals(&mut session);
    assert_eq!(session.editor().display(), "3");
    assert!(session.editor().is_result());
    assert!(!session.is_solving());
    assert_eq!(session.editor().status(), None);
    assert!(finished.effect.is_none());
    let history = finished
        .history
        .unwrap_or_else(|| panic!("a history entry"));
    assert_eq!(history.equation, "1+2");
    assert_eq!(history.answer.to_integer(), 3);
    assert_eq!((history.base, history.representation_base), (10, 10));
}

#[test]
fn an_empty_display_starts_no_solve() {
    // math-equation.vala:1413-1414 and :1560-1561.
    let mut session = idle_session();
    assert!(equals_job(&mut session).is_none());
    assert!(session.factorise().is_none());
    assert!(!session.is_solving());
}

/// The stream `rand` draws from is asked for only where a job starts: not
/// for an empty display, nor while a job runs; and a stream refused starts
/// no job and leaves the display as it was.
#[test]
fn a_stream_is_asked_for_only_where_a_job_starts_and_a_refused_one_starts_none() {
    let refused = |session: &mut Session| {
        let asked = std::cell::Cell::new(false);
        let solved = session.solve(
            &Variables::new(),
            &Functions::new(),
            &Units::english(),
            ENGLISH_KEYWORDS,
            || {
                asked.set(true);
                Err::<RandomStream, &str>("refused")
            },
        );
        (solved.map(|job| job.is_some()), asked.get())
    };
    assert_eq!(refused(&mut idle_session()), (Ok(false), false));
    let mut session = session_showing("2+2", false);
    assert_eq!(refused(&mut session), (Err("refused"), true));
    assert!(!session.is_solving());
    assert_eq!(session.editor().display(), "2+2");
    let job = equals_job(&mut session).unwrap_or_else(|| panic!("a job"));
    assert_eq!(refused(&mut session), (Ok(false), false));
    session.finish(job.run());
    assert_eq!(session.editor().display(), "4");
}

#[test]
fn a_running_solve_turns_further_ones_away() {
    // math-equation.vala:1409-1411 and :1556-1558.
    let mut session = session_showing("2\u{d7}3", false);
    let job = equals_job(&mut session).unwrap_or_else(|| panic!("a job"));
    assert!(session.is_solving());
    assert!(equals_job(&mut session).is_none());
    assert!(session.factorise().is_none());
    let finished = session.finish(job.run());
    assert!(finished.history.is_some());
    assert_eq!(session.editor().display(), "6");
}

#[test]
fn a_solve_ends_the_number_mode() {
    // math-equation.vala:1428.
    let mut session = session_showing("2", false);
    session
        .editor_mut()
        .set_number_mode(NumberMode::Superscript);
    let job = equals_job(&mut session);
    assert_eq!(session.editor().number_mode(), NumberMode::Normal);
    assert!(job.is_some());
}

#[test]
fn equals_on_an_answer_repeats_the_last_operation() {
    // math-equation.vala:1383-1405 and :1416-1424.
    let mut session = session_showing("1+2", false);
    pressed_equals(&mut session);
    assert_eq!(session.editor().display(), "3");
    let finished = pressed_equals(&mut session);
    assert_eq!(session.editor().display(), "5");
    let history = finished
        .history
        .unwrap_or_else(|| panic!("a history entry"));
    assert_eq!(history.equation, "3+2");
    pressed_equals(&mut session);
    assert_eq!(session.editor().display(), "7");
    session.editor_mut().undo();
    assert_eq!(session.editor().display(), "5+2");
    assert_eq!(session.editor().answer_span(), Some(0..1));
    assert_eq!(session.editor().answer().to_integer(), 5);
    session.editor_mut().undo();
    assert_eq!(session.editor().display(), "3+2");
}

#[test]
fn equals_on_a_number_no_solve_made_repeats_nothing() {
    let mut session = idle_session();
    session
        .editor_mut()
        .set_number(&Number::integer(Settings::default().precision, 5));
    let job = equals_job(&mut session).unwrap_or_else(|| panic!("a job"));
    let finished = session.finish(job.run());
    assert!(finished.job.is_none() && finished.history.is_none());
    assert_eq!(session.editor().display(), "5");
    assert!(!session.is_solving());
}

#[test]
fn an_unknown_variable_is_selected_in_the_display() {
    // math-equation.vala:1284-1289, :1361-1374, and math-display.vala:533-545,
    // which selects the error's characters.
    let mut session = session_showing("1+x", false);
    pressed_equals(&mut session);
    assert_eq!(status_line(&session), "Unknown variable \u{201c}x\u{201d}");
    assert_eq!(session.editor().error_span(), Some(2..3));
    assert_eq!(session.editor().selection(), Some(2..3));
    assert_eq!(session.editor().cursor(), 2);
}

#[test]
fn the_selected_error_skips_separators_and_spans_the_answer() {
    // math-equation.vala:700-728 and :1437-1466, read exactly.
    let mut session = session_showing("1234+z", true);
    assert_eq!(session.editor().display(), "1,234+z");
    pressed_equals(&mut session);
    assert_eq!(session.editor().selection(), Some(6..7));
    let mut session = session_showing("", true);
    session
        .editor_mut()
        .set_number(&Number::integer(Settings::default().precision, 12_345));
    session.editor_mut().insert("+");
    session.editor_mut().insert("z");
    assert_eq!(session.editor().display(), "12,345+z");
    pressed_equals(&mut session);
    assert_eq!(session.editor().selection(), Some(7..8));
}

#[test]
fn brackets_around_an_error_are_selected_with_it() {
    // math-equation.vala:1517-1529.
    let mut session = session_showing("2\u{d7}((z))", false);
    pressed_equals(&mut session);
    assert_eq!(session.editor().selection(), Some(2..7));
}

#[test]
fn brackets_left_open_or_closed_by_an_error_are_taken_in() {
    // math-equation.vala:1476-1510: the error's own brackets are closed
    // and opened by those beside it, then pairs around it are taken in.
    let expectations = [
        ("0^(\u{2212}1)", 0..6),
        ("((0)^\u{2212}1)", 0..8),
        ("2\u{d7}(0^(\u{2212}1))", 2..10),
    ];
    for (text, selected) in expectations {
        let mut session = session_showing(text, false);
        pressed_equals(&mut session);
        let expected = "The power of zero is undefined for a negative exponent";
        assert_eq!(status_line(&session), expected, "{text}");
        assert_eq!(session.editor().selection(), Some(selected), "{text}");
    }
}

#[test]
fn a_refused_edit_keeps_the_error_selected() {
    // Requirement: a refused edit changes nothing, the characters a failed
    // solve marked included (the editor's bound). Technique: an edit the
    // bound refuses right after a failed solve, the expression at the
    // bound. Oracle: the error's span and the selection the solve left.
    let bound = Limits::interactive().input_characters;
    let mut session = session_showing(&format!("x+{}", "1".repeat(bound - 2)), false);
    pressed_equals(&mut session);
    assert_eq!(session.editor().error_span(), Some(0..1));
    session.editor_mut().paste("23");
    assert_eq!(status_line(&session), "Expression is too long");
    assert_eq!(session.editor().error_span(), Some(0..1));
    assert_eq!(session.editor().selection(), Some(0..1));
}

#[test]
fn a_malformed_expression_selects_nothing() {
    // math-equation.vala:1332-1335: no characters for this failure.
    let mut session = session_showing("1+", false);
    pressed_equals(&mut session);
    assert_eq!(status_line(&session), "Malformed expression");
    assert_eq!(session.editor().selection(), None);
    assert_eq!(session.editor().error_span(), None);
}

#[test]
fn an_error_after_the_display_changed_selects_nothing() {
    let mut session = session_showing("1+x", false);
    let job = equals_job(&mut session).unwrap_or_else(|| panic!("a job"));
    session.editor_mut().insert("2");
    session.finish(job.run());
    assert_eq!(status_line(&session), "Unknown variable \u{201c}x\u{201d}");
    assert_eq!(session.editor().selection(), None);
}

#[test]
fn assignments_come_back_as_effects() {
    // math-equation.vala:1797-1801: the program sets the variable.
    let mut session = session_showing("x=5", false);
    let finished = pressed_equals(&mut session);
    match finished.effect {
        Some(Effect::Assignment { name, value }) => {
            assert_eq!(name, "x");
            assert_eq!(value.to_integer(), 5);
        }
        other => panic!("an assignment of x, not {other:?}"),
    }
    assert_eq!(session.editor().display(), "5");
}

#[test]
fn variables_and_the_answer_are_read_from_the_snapshot() {
    let mut variables = Variables::new();
    variables.set("y", Number::integer(Settings::default().precision, 4));
    let mut session = session_showing("y\u{d7}2", false);
    let job = session.solve(
        &variables,
        &Functions::new(),
        &Units::english(),
        ENGLISH_KEYWORDS,
        RandomStream::from_system,
    );
    variables.set("y", Number::integer(Settings::default().precision, 100));
    let job = job
        .expect("the kernel's randomness")
        .unwrap_or_else(|| panic!("a job"));
    session.finish(job.run());
    assert_eq!(session.editor().display(), "8");
    session.editor_mut().insert("+");
    session.editor_mut().insert("1");
    pressed_equals(&mut session);
    assert_eq!(session.editor().display(), "9");
}

#[test]
fn clear_cancels_the_running_job() {
    // math-equation.vala:1612-1624, which upstream's thread never heard.
    let mut session = session_showing("2+2", false);
    let job = equals_job(&mut session).unwrap_or_else(|| panic!("a job"));
    session.clear();
    assert!(!session.is_solving());
    let outcome = job.run();
    assert!(
        outcome_said(&outcome).contains("TimedOut"),
        "{}",
        outcome_said(&outcome)
    );
    let finished = session.finish(outcome);
    assert!(finished.history.is_none());
    assert!(session.editor().is_empty());
}

#[test]
fn an_outcome_of_an_earlier_job_is_ignored() {
    let mut session = session_showing("2+2", false);
    let first = equals_job(&mut session).unwrap_or_else(|| panic!("a job"));
    session.clear();
    session.editor_mut().set("3+3");
    let second = equals_job(&mut session).unwrap_or_else(|| panic!("a job"));
    let finished = session.finish(first.run());
    assert!(finished.history.is_none());
    assert!(session.is_solving());
    session.finish(second.run());
    assert_eq!(session.editor().display(), "6");
}

#[test]
fn dropping_the_session_cancels_its_job() {
    let mut session = session_showing("2+2", false);
    let job = equals_job(&mut session).unwrap_or_else(|| panic!("a job"));
    drop(session);
    let outcome = job.run();
    assert!(
        outcome_said(&outcome).contains("TimedOut"),
        "{}",
        outcome_said(&outcome)
    );
}

#[test]
fn calculating_is_said_while_a_job_runs() {
    // math-equation.vala:1342-1347 and :456-462: an edit keeps the status
    // while a solve runs.
    let mut session = session_showing("2+2", false);
    session.show_progress();
    assert_eq!(session.editor().status(), None);
    let job = equals_job(&mut session).unwrap_or_else(|| panic!("a job"));
    session.show_progress();
    assert_eq!(status_line(&session), "Calculating");
    session.editor_mut().insert("1");
    assert_eq!(status_line(&session), "Calculating");
    session.finish(job.run());
    assert_eq!(session.editor().status(), None);
}

#[test]
fn factorising_writes_the_prime_factors() {
    // math-equation.vala:1532-1577.
    let mut session = session_showing("12", false);
    let job = session.factorise().unwrap_or_else(|| panic!("a job"));
    let finished = session.finish(job.run());
    assert!(finished.history.is_none() && finished.effect.is_none());
    assert_eq!(session.editor().display(), "2\u{d7}2\u{d7}3");
    assert_eq!(session.editor().answer_span(), None);
    assert_eq!(session.editor().status(), None);
}

#[test]
fn factorising_needs_an_integer() {
    // math-equation.vala:1563-1569.
    for text in ["1.5", "+", "1+"] {
        let mut session = session_showing(text, false);
        assert!(session.factorise().is_none());
        assert_eq!(
            status_line(&session),
            "Need an integer to factorize",
            "{text}"
        );
    }
}

#[test]
fn a_cancelled_factorisation_shows_nothing() {
    let mut session = session_showing("1000000007", false);
    let job = session.factorise().unwrap_or_else(|| panic!("a job"));
    session.clear();
    let finished = session.finish(job.run());
    assert!(finished.job.is_none());
    assert!(session.editor().is_empty());
}

#[test]
fn a_converted_answer_keeps_its_base_when_written_anew() {
    // The answer's base, which upstream's state kept but never set
    // (math-equation.vala:31, :497-498).
    let mut session = session_showing("1048575 in hex", false);
    let finished = pressed_equals(&mut session);
    assert_eq!(session.editor().display(), "FFFFF\u{2081}\u{2086}");
    let history = finished
        .history
        .unwrap_or_else(|| panic!("a history entry"));
    assert_eq!(history.representation_base, 16);
    session.editor_mut().set_show_separators(true);
    assert_eq!(session.editor().display(), "F\u{202f}FFFF\u{2081}\u{2086}");
    assert_eq!(session.editor().serialiser().representation_base, 10);
}

#[test]
fn random_numbers_are_drawn_for_each_job() {
    let mut session = session_showing("rand", false);
    pressed_equals(&mut session);
    let first = session.editor().answer().to_double();
    assert!((0.0..1.0).contains(&first));
    session.editor_mut().set("rand");
    pressed_equals(&mut session);
    assert!((session.editor().answer().to_double() - first).abs() > 0.0);
}

#[test]
fn jobs_and_outcomes_cross_to_other_threads() {
    fn crosses<T: Send>() {}
    crosses::<Job>();
    crosses::<Outcome>();
    crosses::<Finished>();
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Any sum of two naturals solves to their sum, and `=` again adds the
    /// second once more.
    #[test]
    fn every_sum_solves_and_repeats(first in 0i64..1_000_000, second in 1i64..1_000_000) {
        let mut session = session_showing(&format!("{first}+{second}"), false);
        pressed_equals(&mut session);
        prop_assert_eq!(session.editor().answer().to_integer(), first + second);
        pressed_equals(&mut session);
        prop_assert_eq!(session.editor().answer().to_integer(), first + 2 * second);
    }
}
