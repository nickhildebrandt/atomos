// SPDX-License-Identifier: GPL-3.0-or-later

//! The keys' shared actions, the window's own actions and keys, and the
//! panels' actions beyond the ones the main tests press.

use adw::prelude::*;
use atomos_calculator::equation::NumberMode;
use atomos_calculator::settings::View;
use gtk::gdk::{Key, ModifierType};

use super::{descendants, drained, key_pressed, keyed, on, press, solved, window};

/// The window's equation after an action with a text target.
fn after(window: &atomos_calculator::window::Window, action: &str, target: &str) -> String {
    on(window).equation().clear();
    press(window, action, Some(&target.to_variant()));
    on(window).equation().display()
}

/// Each shared action with a text inserts its text in its way.
pub(crate) fn inserted() {
    let window = window(View::Scientific);
    assert_eq!(after(&window, "cal.insert-general", "7"), "7");
    assert_eq!(after(&window, "cal.insert-alpha", "x"), "x");
    assert_eq!(after(&window, "cal.insert-function", "sin"), "sin ");
    assert_eq!(
        after(&window, "cal.insert-symbol-before", "\u{221a}"),
        "\u{221a}"
    );
    assert_eq!(after(&window, "cal.insert-symbol-after", "!"), "!");
    assert_eq!(after(&window, "cal.insert-exponent", "e"), "e");
    assert_eq!(
        on(&window).equation().number_mode(),
        NumberMode::Superscript
    );
    on(&window).equation().set_number_mode(NumberMode::Normal);
    let equation = on(&window).equation();
    equation.clear();
    press(
        &window,
        "cal.insert-brackets",
        Some(&("(", ")").to_variant()),
    );
    assert_eq!(equation.display(), "(");
    equation.set_text("5");
    let buffer = equation.buffer();
    buffer.select_range(&buffer.start_iter(), &buffer.end_iter());
    press(
        &window,
        "cal.insert-brackets",
        Some(&("(", ")").to_variant()),
    );
    assert_eq!(equation.display(), "(5)");
    equation.clear();
    keyed(&window, "9");
    press(&window, "cal.square", None);
    assert_eq!(equation.display(), "9\u{b2}");
    equation.clear();
    press(&window, "cal.nth-root", None);
    assert!(equation.display().contains('\u{221a}'));
    equation.clear();
    press(&window, "cal.logarithm", None);
    assert!(equation.display().starts_with("log"));
    equation.clear();
    keyed(&window, "1");
    press(&window, "cal.insert-numeric-point", None);
    keyed(&window, "5");
    assert_eq!(equation.display(), "1.5");
    press(&window, "cal.undo", None);
    assert_eq!(equation.display(), "1.");
    press(&window, "cal.clear", None);
    assert_eq!(equation.display(), "");
    window.destroy();
}

/// The superscript key turns the view on, again turns it off, and the
/// subscript key takes over from it; the key's state follows.
pub(crate) fn number_mode() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    let state = || {
        on(&window)
            .visible_panel()
            .and_then(|panel| {
                descendants(&panel).into_iter().find(|widget| {
                    widget.buildable_id().as_deref() == Some("calc_superscript_button")
                })
            })
            .and_downcast::<gtk::ToggleButton>()
            .is_some_and(|key| key.is_active())
    };
    keyed(&window, "2 ");
    press(
        &window,
        "cal.set-number-mode",
        Some(&"superscript".to_variant()),
    );
    assert_eq!(equation.number_mode(), NumberMode::Superscript);
    assert!(state());
    assert_eq!(equation.display(), "2", "the trailing space is taken off");
    keyed(&window, "3");
    assert_eq!(equation.display(), "2\u{b3}");
    press(
        &window,
        "cal.set-number-mode",
        Some(&"subscript".to_variant()),
    );
    assert_eq!(equation.number_mode(), NumberMode::Subscript);
    assert!(!state());
    press(
        &window,
        "cal.set-number-mode",
        Some(&"subscript".to_variant()),
    );
    assert_eq!(equation.number_mode(), NumberMode::Normal);
    press(&window, "cal.set-number-mode", Some(&"normal".to_variant()));
    assert_eq!(equation.number_mode(), NumberMode::Normal);
    window.destroy();
}

/// Shift holds the inverse while it is down; Ctrl with B, O, D or H sets
/// the base in the programming view only.
pub(crate) fn window_keys() {
    let window = window(View::Programming);
    assert!(!key_pressed(&window, Key::Shift_L, ModifierType::empty()));
    assert!(on(&window).inverse());
    let released = window
        .observe_controllers()
        .into_iter()
        .filter_map(Result::ok)
        .find_map(|controller| controller.downcast::<gtk::EventControllerKey>().ok())
        .unwrap_or_else(|| panic!("no key controller on the window"));
    released.emit_by_name::<()>(
        "key-released",
        &[&Key::Shift_R, &0_u32, &ModifierType::empty()],
    );
    assert!(!on(&window).inverse());
    released.emit_by_name::<()>("key-released", &[&Key::a, &0_u32, &ModifierType::empty()]);
    for (key, base) in [(Key::b, 2), (Key::o, 8), (Key::h, 16), (Key::d, 10)] {
        assert!(key_pressed(&window, key, ModifierType::CONTROL_MASK));
        assert_eq!(on(&window).equation().number_base(), base);
        assert_eq!(on(&window).programming_base(), base);
    }
    assert!(!key_pressed(&window, Key::x, ModifierType::CONTROL_MASK));
    window.set_view(View::Basic);
    drained();
    assert!(!key_pressed(&window, Key::h, ModifierType::CONTROL_MASK));
    assert_eq!(on(&window).equation().number_base(), 10);
    window.destroy();
}

/// Copy puts the display in the clipboard; paste puts the clipboard in the
/// display, or in the converter in the conversion view.
pub(crate) fn copy_and_paste() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    keyed(&window, "12");
    WidgetExt::activate_action(&window, "win.copy", None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let clipboard = window.clipboard();
    let copied = clipboard
        .content()
        .and_then(|content| content.value(glib::Type::STRING).ok())
        .and_then(|value| value.get::<String>().ok());
    assert_eq!(copied.as_deref(), Some("12"));
    clipboard.set_text("34");
    equation.clear();
    WidgetExt::activate_action(&window, "win.paste", None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    super::until("the paste", || equation.display() == "34");
    clipboard.set_text(&"9".repeat(1 << 17));
    WidgetExt::activate_action(&window, "win.paste", None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    super::until("the refusal", || !equation.status().is_empty());
    assert_eq!(
        (equation.display().as_str(), equation.status().as_str()),
        ("34", "Expression is too long")
    );
    // Requirement: a paste that finds no text is said, never swallowed
    // (archreview-r31 R31-10). Technique: fault injection, a clipboard
    // emptied. Oracle: the display unchanged and the program's message.
    clipboard
        .set_content(None::<&gtk::gdk::ContentProvider>)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    equation.set_text("34");
    drained();
    assert_eq!(equation.status(), "");
    WidgetExt::activate_action(&window, "win.paste", None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    super::until("the clipboard's failure", || !equation.status().is_empty());
    assert_eq!(
        (equation.display().as_str(), equation.status().as_str()),
        ("34", "The clipboard holds no text to paste")
    );
    window.set_view(View::Conversion);
    drained();
    clipboard.set_text("5");
    WidgetExt::activate_action(&window, "win.paste", None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    drained();
    assert_eq!(equation.display(), "34", "the converter takes the paste");
    window.destroy();
}

/// Undo and redo leave the display alone in the conversion view.
pub(crate) fn conversion_undo() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    keyed(&window, "1+1=");
    WidgetExt::activate_action(&window, "win.undo", None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert_eq!(equation.display(), "1+1");
    keyed(&window, "=");
    WidgetExt::activate_action(&window, "win.undo", None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    window.set_view(View::Conversion);
    drained();
    for action in ["win.undo", "win.redo"] {
        WidgetExt::activate_action(&window, action, None)
            .unwrap_or_else(|error| panic!("{}", super::said(&error)));
        assert_eq!(equation.display(), "1+1");
    }
    window.set_view(View::Basic);
    drained();
    WidgetExt::activate_action(&window, "win.redo", None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert_eq!(equation.display(), "2");
    window.destroy();
}

/// The history is walked back and forth from the display, the display's
/// text kept for the walk's end; the clear action empties the history and
/// the saved one.
pub(crate) fn history_walked() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    keyed(&window, "1+1=");
    keyed(&window, "2+2=");
    equation.clear();
    keyed(&window, "7");
    on(&window).walk_history(false);
    assert_eq!(
        equation.display(),
        "7",
        "there is nothing after the present"
    );
    on(&window).walk_history(true);
    assert_eq!(equation.display(), "2+2");
    on(&window).walk_history(true);
    assert_eq!(equation.display(), "1+1");
    on(&window).walk_history(true);
    assert_eq!(
        equation.display(),
        "1+1",
        "there is nothing before the first"
    );
    on(&window).walk_history(false);
    assert_eq!(equation.display(), "2+2");
    on(&window).walk_history(false);
    assert_eq!(
        equation.display(),
        "7",
        "the walk ends at the text it began from"
    );
    on(&window).walk_history(false);
    assert_eq!(equation.display(), "7");
    WidgetExt::activate_action(&window, "win.clear", None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert!(on(&window).history().is_empty(), "the history is empty");
    assert_eq!(on(&window).worksheet().calculations.len(), 0);
    keyed(&window, "3+3=");
    assert_eq!(on(&window).worksheet().calculations.len(), 1);
    window.destroy();
}

/// The factorise key factorises the display's number.
pub(crate) fn factorised() {
    let window = window(View::Scientific);
    let equation = on(&window).equation();
    keyed(&window, "12");
    press(&window, "cal.factorize", None);
    solved(&equation);
    assert_eq!(equation.display(), "2\u{d7}2\u{d7}3");
    window.destroy();
}

/// The term dialog: Enter moves from field to field and calculates in the
/// last; a field left without a number holds zero; cancel closes it.
pub(crate) fn financial_fields() {
    let window = window(View::Financial);
    let equation = on(&window).equation();
    press(
        &window,
        "cal.launch-finc-dialog",
        Some(&"ctrm_dialog".to_variant()),
    );
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no dialog"));
    let fields: Vec<adw::EntryRow> = descendants(dialog.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<adw::EntryRow>().ok())
        .collect();
    assert_eq!(fields.len(), 3);
    assert!(fields.iter().all(|field| field.text() == "0"));
    fields[0].set_text("");
    fields[0].emit_by_name::<()>("entry-activated", &[]);
    drained();
    let focused = gtk::prelude::GtkWindowExt::focus(&window);
    assert!(focused.is_some_and(|widget| widget.is_ancestor(&fields[1])));
    fields[1].set_text("\u{2212}");
    fields[0].grab_focus();
    drained();
    assert_eq!(fields[1].text(), "0", "a field left as a sign holds zero");
    fields[0].set_text("2");
    fields[1].set_text("4");
    fields[2].set_text("0.1");
    fields[2].emit_by_name::<()>("entry-activated", &[]);
    solved(&equation);
    assert!(window.visible_dialog().is_none());
    assert_ne!(equation.display(), "");
    let shown = equation.display();
    press(
        &window,
        "cal.launch-finc-dialog",
        Some(&"ctrm_dialog".to_variant()),
    );
    press(
        &window,
        "cal.launch-finc-dialog",
        Some(&"no_such_dialog".to_variant()),
    );
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no dialog"));
    let cancel = descendants(dialog.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some("_Cancel"))
        .unwrap_or_else(|| panic!("no cancel button"));
    cancel.emit_clicked();
    drained();
    assert!(window.visible_dialog().is_none());
    assert_eq!(equation.display(), shown);
    press(
        &window,
        "cal.launch-finc-dialog",
        Some(&"ctrm_dialog".to_variant()),
    );
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no dialog"));
    let fields: Vec<adw::EntryRow> = descendants(dialog.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<adw::EntryRow>().ok())
        .collect();
    fields[0].set_text("#");
    fields[2].emit_by_name::<()>("entry-activated", &[]);
    solved(&equation);
    assert_ne!(
        equation.status(),
        "",
        "a calculation of zeros fails, and says so"
    );
    assert_eq!(equation.display(), shown);
    window.destroy();
}

/// The word size menu and the octal base relabel their keys; a float shows
/// its bits at 32 and 64 bits, and nothing at other sizes; a negative
/// number is said with its sign; a complex number shows no bits.
pub(crate) fn programming_more() {
    let window = window(View::Programming);
    let equation = on(&window).equation();
    press(&window, "cal.set-base", Some(&"8".to_variant()));
    assert_eq!(equation.number_base(), 8);
    keyed(&window, "17");
    assert!(
        equation.base_label().contains("15\u{2081}\u{2080}"),
        "{}",
        equation.base_label()
    );
    equation.clear();
    press(&window, "cal.set-base", Some(&"10".to_variant()));
    keyed(&window, "1.5");
    let panel = on(&window)
        .visible_panel()
        .unwrap_or_else(|| panic!("no panel"));
    let bit = |bit: i32| {
        let id = format!("toggle_bit_{}_button", 63 - bit);
        descendants(&panel)
            .into_iter()
            .find(|widget| widget.buildable_id().as_deref() == Some(id.as_str()))
            .unwrap_or_else(|| panic!("no key {id}"))
    };
    let grid = descendants(&panel)
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some("bit_panel"))
        .unwrap_or_else(|| panic!("no bit panel"));
    for (size, exponent) in [("64", 52), ("32", 23)] {
        press(&window, "cal.set-word-size", Some(&size.to_variant()));
        assert!(grid.is_sensitive(), "{size}");
        assert!(bit(exponent).has_css_class("accent"), "{size}");
        assert_eq!(
            equation.base_label(),
            "",
            "a float is said in no other base"
        );
    }
    press(&window, "cal.set-word-size", Some(&"16".to_variant()));
    assert!(!grid.is_sensitive(), "a float has no bits at 16");
    assert!(!bit(52).has_css_class("accent"));
    assert_eq!(equation.base_label(), "");
    press(&window, "cal.set-word-size", Some(&"sixteen".to_variant()));
    assert_eq!(equation.word_size(), 16);
    equation.clear();
    keyed(&window, "0-5=");
    assert!(
        equation.base_label().contains('\u{2212}'),
        "{}",
        equation.base_label()
    );
    equation.set_text("i");
    equation.solve();
    solved(&equation);
    assert_eq!(equation.base_label(), "");
    press(&window, "cal.toggle-bit", Some(&(-1_i32).to_variant()));
    window.set_view(View::Basic);
    drained();
    equation.set_number_base(16);
    assert_eq!(
        on(&window).programming_base(),
        10,
        "the base follows the programming view only"
    );
    window.destroy();
}

/// A narrow window lays the bits out in four rows, and one whose keys are
/// wider than the two-column width beside the history pane back in two.
pub(crate) fn narrow_bits() {
    let window = window(View::Programming);
    window.set_default_size(360, 700);
    atomos_desktop_testkit::picture::presented(&window)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let panel = on(&window)
        .visible_panel()
        .unwrap_or_else(|| panic!("no panel"));
    let grid = descendants(&panel)
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some("bit_panel"))
        .and_downcast::<gtk::Grid>()
        .unwrap_or_else(|| panic!("no bit panel"));
    assert!(
        grid.child_at(2, 6).is_some(),
        "the bits fold into four rows"
    );
    window.set_default_size(1020, 700);
    atomos_desktop_testkit::picture::presented(&window)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert!(
        grid.child_at(20, 0).is_some(),
        "the bits unfold into two rows"
    );
    window.destroy();
}

/// The command line's absent equation and view change nothing; the
/// tab's base, chosen by its key, is the programming view's base.
pub(crate) fn launched_without() {
    let window = window(View::Programming);
    let equation = on(&window).equation();
    keyed(&window, "12");
    window.enter(None);
    window.show_view(None);
    assert_eq!(equation.display(), "12");
    assert_eq!(window.view(), View::Programming);
    on(&window).set_programming_base(16);
    assert_eq!(equation.number_base(), 16);
    assert_eq!(on(&window).worksheet().base, 16);
    window.destroy();
}
