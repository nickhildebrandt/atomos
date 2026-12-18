// SPDX-License-Identifier: GPL-3.0-or-later

//! The keys' actions every panel shares, the group `cal` on the panels'
//! stack (GNOME Calculator 51.1's `MathButtons`, `src/math-buttons.vala`).
//! A panel adds its own actions in a `cal` group of its own, which GTK
//! looks in first.

use gtk::prelude::*;

use crate::equation::{Equation, NumberMode};
use crate::window::Window;

/// An action that edits with a text: the action's target.
type TextEdit = fn(&Window, &str);

/// An action that edits without a target.
type Edit = fn(&Equation);

/// The group of the shared actions, each an edit of the window's equation.
#[must_use]
pub(crate) fn group(window: &Window) -> gio::SimpleActionGroup {
    let actions = gio::SimpleActionGroup::new();
    add_text_edits(&actions, window);
    add_inserts(&actions, window);
    add_plain_edits(&actions, window);
    actions
}

/// Adds the actions that edit with their target's text.
fn add_text_edits(actions: &gio::SimpleActionGroup, window: &Window) {
    let texts: [(&str, TextEdit); 7] = [
        ("insert-general", |window, text| {
            window.equation().insert(text);
        }),
        ("insert-alpha", |window, text| {
            typed(window, |equation| equation.insert_alpha(text));
        }),
        ("insert-function", |window, name| {
            window.equation().insert_function(name);
        }),
        ("insert-symbol-before", |window, symbol| {
            window.equation().insert_symbol(symbol, false);
        }),
        ("insert-symbol-after", |window, symbol| {
            window.equation().insert_symbol(symbol, true);
        }),
        ("insert-exponent", |window, base| {
            typed(window, |equation| equation.insert_exponent(base));
        }),
        ("set-number-mode", |window, mode| {
            set_number_mode(&window.equation(), mode);
        }),
    ];
    for (name, edit) in texts {
        let action = if name == "set-number-mode" {
            let action = gio::SimpleAction::new_stateful(
                name,
                Some(glib::VariantTy::STRING),
                &"normal".to_variant(),
            );
            // The state follows the equation's number mode.
            window
                .equation()
                .bind_property("number-mode", &action, "state")
                .transform_to(|_, mode: NumberMode| Some(mode_word(mode).to_variant()))
                .sync_create()
                .build();
            action
        } else {
            gio::SimpleAction::new(name, Some(glib::VariantTy::STRING))
        };
        action.connect_activate(glib::clone!(
            #[weak]
            window,
            move |_, text| {
                if let Some(text) = text.and_then(glib::Variant::str) {
                    edit(&window, text);
                }
            }
        ));
        actions.add_action(&action);
    }
}

/// Adds the actions that insert a digit or a pair of brackets.
fn add_inserts(actions: &gio::SimpleActionGroup, window: &Window) {
    let equation = window.equation();
    let digit = gio::SimpleAction::new("insert-digit", Some(glib::VariantTy::INT32));
    digit.connect_activate(glib::clone!(
        #[weak]
        window,
        move |_, digit| {
            if let Some(digit) = digit
                .and_then(glib::Variant::get::<i32>)
                .and_then(|digit| u32::try_from(digit).ok())
            {
                typed(&window, |equation| equation.insert_digit(digit));
            }
        }
    ));
    actions.add_action(&digit);
    let brackets = gio::SimpleAction::new(
        "insert-brackets",
        Some(glib::VariantTy::new("(ss)").unwrap_or(glib::VariantTy::ANY)),
    );
    brackets.connect_activate(glib::clone!(
        #[weak]
        equation,
        move |_, pair| {
            let pair = pair.and_then(glib::Variant::get::<(String, String)>);
            let pair = pair.and_then(|(opening, closing)| {
                Some((opening.chars().next()?, closing.chars().next()?))
            });
            if let Some((opening, closing)) = pair {
                equation.insert_brackets(opening, closing);
            }
        }
    ));
    actions.add_action(&brackets);
}

/// Adds the actions that edit without a target.
fn add_plain_edits(actions: &gio::SimpleActionGroup, window: &Window) {
    let equation = window.equation();
    let plain: [(&str, Edit); 8] = [
        ("insert-numeric-point", Equation::insert_numeric_point),
        ("subtract", Equation::insert_subtract),
        ("square", Equation::insert_square),
        ("nth-root", Equation::insert_nth_root),
        ("logarithm", Equation::insert_logarithm),
        ("undo", Equation::undo),
        ("clear", Equation::clear),
        ("solve", Equation::solve),
    ];
    for (name, edit) in plain {
        let action = gio::SimpleAction::new(name, None);
        action.connect_activate(glib::clone!(
            #[weak]
            equation,
            #[weak]
            window,
            move |_, _| {
                if name == "solve" {
                    window.announce_next_answer();
                }
                edit(&equation);
            }
        ));
        actions.add_action(&action);
    }
}

/// A number mode's word, the number mode action's target.
const fn mode_word(mode: NumberMode) -> &'static str {
    match mode {
        NumberMode::Superscript => "superscript",
        NumberMode::Subscript => "subscript",
        NumberMode::Normal => "normal",
    }
}

/// Runs an edit that types a name's letters, the completion held off
/// meanwhile, as upstream.
fn typed(window: &Window, edit: impl FnOnce(&Equation)) {
    let display = window.display();
    display.set_completing(false);
    edit(&window.equation());
    display.set_completing(true);
}

/// Switches the number mode, or back to normal where it is the one on
/// (upstream's `on_set_number_mode`).
fn set_number_mode(equation: &Equation, mode: &str) {
    let current = equation.number_mode();
    let wanted = match mode {
        "superscript" => NumberMode::Superscript,
        "subscript" => NumberMode::Subscript,
        _ => NumberMode::Normal,
    };
    if wanted == current {
        equation.set_number_mode(NumberMode::Normal);
        return;
    }
    equation.set_number_mode(wanted);
    if wanted != NumberMode::Normal && !equation.has_selection() {
        equation.remove_trailing_spaces();
    }
}
