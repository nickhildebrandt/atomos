// SPDX-License-Identifier: GPL-3.0-or-later

//! A session of Debian's Giac, held to what was measured of it (decision
//! 0204): what its settings change, one session at a time, the deepest
//! input, and the answers that are errors.

use std::sync::{Mutex, MutexGuard, PoisonError};

use atomos_giac::{Error, Giac, Input};

/// The tests' one session at a time: each takes it before it opens one.
static SESSION: Mutex<()> = Mutex::new(());

/// The session's turn and the session.
fn session() -> (MutexGuard<'static, ()>, Giac) {
    let turn = SESSION.lock().unwrap_or_else(PoisonError::into_inner);
    let giac = Giac::open().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (turn, giac)
}

/// Giac's answer to a text.
fn asked(giac: &mut Giac, text: &str) -> Result<String, Error> {
    let input = Input::new(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    giac.evaluate(&input)
}

#[test]
fn a_polynomial_is_factored_over_the_rationals() {
    let (_turn, mut giac) = session();
    assert_eq!(asked(&mut giac, "factor(v0^2-2)"), Ok("v0^2-2".to_owned()));
    let factors = asked(&mut giac, "factor(v0^60-1)")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!factors.contains("sqrt"), "{factors}");
    assert_eq!(factors.matches(")*(").count() + 1, 12, "{factors}");
}

#[test]
fn one_session_at_a_time_and_another_once_it_is_closed() {
    let (_turn, giac) = session();
    assert!(matches!(Giac::open(), Err(Error::Open)));
    drop(giac);
    let again = Giac::open().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(again);
}

#[test]
fn an_error_of_the_evaluation_is_giac_s_message() {
    let (_turn, mut giac) = session();
    let error = asked(&mut giac, "diff()").map(|_| ()).unwrap_err();
    assert!(
        matches!(&error, Error::Evaluation { message } if message.contains("Bad Argument Value")),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn an_equation_in_the_arguments_of_solve_is_an_equation() {
    let (_turn, mut giac) = session();
    assert_eq!(
        asked(&mut giac, "solve(v0^2=4,v0)"),
        Ok("[-2,2]".to_owned())
    );
    assert_eq!(asked(&mut giac, "v0"), Ok("v0".to_owned()));
}

#[test]
fn the_deepest_input_is_evaluated_without_exhausting_giac_s_stack() {
    let (_turn, mut giac) = session();
    let depth = atomos_giac::DEEPEST_INPUT;
    let nested = format!("{}0{}", "sin(".repeat(depth), ")".repeat(depth));
    assert_eq!(asked(&mut giac, &nested), Ok("0".to_owned()));
}

#[test]
fn what_cannot_be_parsed_is_undefined() {
    let (_turn, mut giac) = session();
    assert_eq!(asked(&mut giac, "1+"), Ok("undef".to_owned()));
}
