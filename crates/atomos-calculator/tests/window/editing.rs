// SPDX-License-Identifier: GPL-3.0-or-later

//! The equation behind the display: selections, deletions, the
//! preferences that write its numbers, solves that run long or repeat,
//! and the person's names kept in their files.

use adw::prelude::*;
use atomos_calculator::completion_provider::{self, Kind};
use atomos_calculator::equation::{Equation, NumberMode};
use atomos_calculator::names::Names;
use atomos_calculator::session::Session;
use atomos_calculator::settings::{View, keys as setting};
use atomos_calculator::window::Window;
use atomos_testkit::timeout::Timeout;

use super::{keyed, on, press, said, settled, solved, window};

/// The display's text selected from `start` to `end`, the cursor at `end`.
fn selected(equation: &atomos_calculator::equation::Equation, start: i32, end: i32) {
    let buffer = equation.buffer();
    buffer.select_range(&buffer.iter_at_offset(end), &buffer.iter_at_offset(start));
}

/// A selection made either way is kept by an edit that leaves it, and
/// replaced by a typed digit; a deletion in the view deletes in the
/// equation.
pub(crate) fn selections() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    equation.set_text("123");
    selected(&equation, 0, 3);
    equation.remove_trailing_spaces();
    assert!(equation.has_selection());
    assert_eq!(equation.selected_or_whole(), "123");
    selected(&equation, 3, 0);
    equation.remove_trailing_spaces();
    assert_eq!(equation.selected_or_whole(), "123");
    keyed(&window, "9");
    assert_eq!(equation.display(), "9");
    assert_eq!(
        equation.selected_or_whole(),
        "9",
        "without a selection, the whole"
    );
    equation.set_text("456");
    let buffer = equation.buffer();
    let (mut start, mut end) = (buffer.iter_at_offset(1), buffer.iter_at_offset(2));
    assert!(buffer.delete_interactive(&mut start, &mut end, true));
    settled();
    assert_eq!(equation.display(), "46");
    window.destroy();
}

/// The number format and the precision come from the settings.
pub(crate) fn number_settings() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    let settings = window.settings();
    let mut written = Vec::new();
    for format in ["fixed", "scientific", "engineering", "automatic"] {
        settings
            .set_string(setting::NUMBER_FORMAT, format)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        equation.set_text("12345\u{d7}10");
        equation.solve();
        solved(&equation);
        written.push(equation.display());
    }
    assert_eq!(written[0], "123450", "{written:?}");
    assert!(written[1].contains("\u{d7}10"), "{written:?}");
    assert!(written[2].contains("\u{d7}10\u{b3}"), "{written:?}");
    equation.set_text("7");
    settings
        .set_int(setting::PRECISION, 2048)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        (equation.precision(), equation.display().as_str()),
        (2000, "7"),
        "the precision is read as a window starts, and the display kept"
    );
    let next = Window::new(&super::registered(), &settings, &Session::detached());
    let precise = on(&next).equation();
    assert_eq!(precise.precision(), 2048);
    precise.set_text("1\u{f7}3");
    precise.solve();
    solved(&precise);
    assert!(
        precise.display().starts_with("0.333"),
        "{}",
        precise.display()
    );
    next.destroy();
    settings.reset(setting::PRECISION);
    settings.reset(setting::NUMBER_FORMAT);
    window.destroy();
}

/// An empty display solves and factorises nothing; a non-integer
/// factorises to nothing; `=` on an answer repeats the last operation.
pub(crate) fn nothing_and_repeated() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    equation.solve();
    equation.factorise();
    assert!(!equation.in_solve());
    assert_eq!(equation.display(), "");
    equation.set_text("1.5");
    equation.factorise();
    solved(&equation);
    assert_eq!(equation.display(), "1.5");
    equation.clear();
    keyed(&window, "2+3=");
    assert_eq!(equation.display(), "5");
    press(&window, "cal.solve", None);
    solved(&equation);
    assert_eq!(equation.display(), "8");
    window.destroy();
}

/// A long factorisation says "Calculating", takes no second solve while
/// it runs, and ends when the display is cleared.
pub(crate) fn calculating() {
    let window = window(View::Scientific);
    let equation = on(&window).equation();
    equation.set_text("100433627766186892221372630609062766858404681029709092356097");
    equation.factorise();
    assert!(equation.in_solve());
    equation.solve();
    equation.factorise();
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while equation.status() != "Calculating" {
        assert!(std::time::Instant::now() < deadline, "no progress said");
        glib::MainContext::default().iteration(true);
    }
    equation.clear();
    solved(&equation);
    assert_eq!(equation.display(), "");
    assert_eq!(equation.status(), "");
    window.destroy();
}

/// A built-in function cannot be defined anew.
pub(crate) fn built_in_kept() {
    let window = window(View::Scientific);
    let equation = on(&window).equation();
    for name in ["sin", "Sin"] {
        equation.set_text(&format!("{name}(x)=x"));
        equation.solve();
        solved(&equation);
    }
    equation.set_text("sin(0)");
    equation.solve();
    solved(&equation);
    assert_eq!(equation.display(), "0");
    window.destroy();
}

/// The completion of the person's functions shows each one's definition,
/// and its description where it has one.
pub(crate) fn function_completions() {
    let window = window(View::Scientific);
    let equation = on(&window).equation();
    for definition in ["zwice(x)=x\u{d7}2@doubles", "zwain(x)=x+2"] {
        equation.set_text(definition);
        equation.solve();
        solved(&equation);
    }
    let matched = completion_provider::matches(Kind::Function, "zw", Some(&equation));
    assert_eq!(
        matched,
        [
            ("zwain()".to_owned(), "zwain(x)=x+2".to_owned()),
            (
                "zwice()".to_owned(),
                "zwice(x)=x\u{d7}2\ndoubles".to_owned()
            ),
        ]
    );
    window.destroy();
}

/// The superscript key with a selection leaves the selection as it is.
pub(crate) fn number_mode_on_a_selection() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    equation.set_text("2 ");
    selected(&equation, 0, 2);
    press(
        &window,
        "cal.set-number-mode",
        Some(&"superscript".to_variant()),
    );
    assert_eq!(equation.number_mode(), NumberMode::Superscript);
    assert!(equation.has_selection(), "the selection stays");
    press(
        &window,
        "cal.set-number-mode",
        Some(&"superscript".to_variant()),
    );
    window.destroy();
}

/// An equation outside a window keeps the names it is given in its own
/// workspace alone.
pub(crate) fn equation_alone() {
    let equation = Equation::new(&Names::new(
        atomos_calculator_model::equation::Settings::default(),
    ));
    equation.set_text("solitary(x)=x+1");
    equation.solve();
    solved(&equation);
    let matched = completion_provider::matches(Kind::Function, "solit", Some(&equation));
    assert_eq!(matched.len(), 1);
    let other = Equation::new(&Names::new(
        atomos_calculator_model::equation::Settings::default(),
    ));
    let matched = completion_provider::matches(Kind::Function, "solit", Some(&other));
    assert_eq!(matched, Vec::<(String, String)>::new());
}
