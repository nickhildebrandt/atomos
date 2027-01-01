// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-window.vala`; ported to Rust, the actions following the
//! selected tab, the tabs' own beside them.
//!
//! The window's actions: those of the class, installed once, and those
//! whose state or enabled state follows the selected tab, added to each
//! window.

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::Window;
use crate::settings::{View, keys};

/// What one of the window's actions does.
type Command = fn(&Window);

/// Installs the class's actions: the view and the keypad of the selected
/// tab, pasting, a history row's insertion, and the tabs' own.
pub(super) fn install(class: &mut <super::imp::Window as ObjectSubclass>::Class) {
    class.install_property_action("win.view", "view");
    class.install_property_action("win.show-keypad", "keypad");
    class.install_action("win.paste", None, |window, _, _| window.paste());
    // The history pane's choice: an answer to insert.
    class.install_action(
        "win.insert-answer",
        Some(glib::VariantTy::STRING),
        |window, _, answer| {
            window.insert_answer(answer.and_then(glib::Variant::str).unwrap_or_default());
        },
    );
    let tabs: [(&str, Command); 4] = [
        ("win.new-tab", |window| {
            window.open_tab(&atomos_calculator_model::workspace::worksheet::Worksheet::default());
        }),
        ("win.reopen-tab", Window::reopen_tab),
        ("win.close-tab", Window::close_tab),
        ("win.move-tab-to-new-window", Window::move_tab_to_new_window),
    ];
    for (name, act) in tabs {
        class.install_action(name, None, move |window, _, _| act(window));
    }
}

/// Adds the window's actions whose enabled state follows the selected tab:
/// undo and redo where there is something to undo or redo, the switch of
/// the result's form where the result has another, copy, clear and the
/// history's toggle outside the Conversion view.
pub(super) fn add(window: &Window) {
    let actions: [(&str, Command); 5] = [
        ("undo", Window::undo),
        ("redo", Window::redo),
        ("switch-form", Window::switch_form),
        ("copy", Window::copy),
        ("clear", Window::clear_history),
    ];
    for (name, act) in actions {
        let action = gio::SimpleAction::new(name, None);
        action.connect_activate(glib::clone!(
            #[weak]
            window,
            move |_, _| act(&window)
        ));
        match name {
            "undo" => window.bind_property("can-undo", &action, "enabled"),
            "redo" => window.bind_property("can-redo", &action, "enabled"),
            "switch-form" => window.bind_property("can-switch-form", &action, "enabled"),
            _ => window
                .bind_property("view", &action, "enabled")
                .transform_to(|_, view: View| Some(view != View::Conversion)),
        }
        .sync_create()
        .build();
        window.add_action(&action);
    }
    // The pane's own action, its state whether the pane is shown, enabled
    // where the view has a pane; the settings keep the person's choice
    // beside the tabs, read as the window opens and written whenever the
    // person shows or hides the pane there (`Window::keep_history_choice`).
    let pane = &window.imp().history_pane;
    pane.set_open_beside(window.settings().boolean(keys::SHOW_HISTORY));
    pane.connect_open_beside_notify(glib::clone!(
        #[weak]
        window,
        move |pane| window.keep_history_choice(pane.open_beside())
    ));
    window.add_action(&pane.action("show-history"));
}
