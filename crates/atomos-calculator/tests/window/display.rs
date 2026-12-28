// SPDX-License-Identifier: GPL-3.0-or-later

//! The display: its keys, its completion, its status line and its scrolling.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_calculator::completion_proposal::CompletionProposal;
use atomos_calculator::completion_provider::{self, CompletionProvider, Kind};
use atomos_calculator::display::{self as display_module, Display};
use atomos_calculator::equation::{Equation, NumberMode};
use atomos_calculator::settings::{View, keys as setting};
use atomos_calculator::window::Window;
use glib::translate::IntoGlib;
use gtk::gdk::{Key, ModifierType};
use sourceview5::prelude::*;

/// No modifier.
const PLAIN: ModifierType = ModifierType::empty();
/// The Control modifier.
const CONTROL: ModifierType = ModifierType::CONTROL_MASK;
/// The Alt modifier.
const ALT: ModifierType = ModifierType::ALT_MASK;

/// The display's equation view.
fn equation_view(display: &Display) -> sourceview5::View {
    super::descendants(display.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<sourceview5::View>().ok())
        .unwrap_or_else(|| panic!("no equation view"))
}

/// The display's status line: its one text view that is no source view.
fn status_view(display: &Display) -> gtk::TextView {
    super::descendants(display.upcast_ref())
        .into_iter()
        .filter(|widget| widget.type_() == gtk::TextView::static_type())
        .find_map(|widget| widget.downcast::<gtk::TextView>().ok())
        .unwrap_or_else(|| panic!("no status line"))
}

/// The text of the display's status line.
fn status_text(display: &Display) -> String {
    let buffer = status_view(display).buffer();
    buffer
        .text(&buffer.start_iter(), &buffer.end_iter(), false)
        .into()
}

/// The display's spinner.
fn spinner(display: &Display) -> adw::Spinner {
    super::descendants(display.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::Spinner>().ok())
        .unwrap_or_else(|| panic!("no spinner"))
}

/// The display's backspace key.
fn backspace_button(display: &Display) -> gtk::Button {
    super::descendants(display.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.icon_name().as_deref() == Some("edit-clear-symbolic"))
        .unwrap_or_else(|| panic!("no backspace key"))
}

/// A key pressed on the display's own key controller, and whether it took
/// it. The controller is the newest unnamed capture-phase key controller of
/// the view: the view's own read the event GTK is delivering, which an
/// emitted signal has none of, and the completion's list adds one named
/// `gtk-source-completion` while it is shown.
fn display_key(display: &Display, key: Key, modifiers: ModifierType) -> bool {
    let controllers = equation_view(display).observe_controllers();
    let controller = (0..controllers.n_items())
        .filter_map(|position| {
            controllers
                .item(position)
                .and_downcast::<gtk::EventControllerKey>()
        })
        .find(|controller| {
            controller.propagation_phase() == gtk::PropagationPhase::Capture
                && controller.name().is_none()
        })
        .unwrap_or_else(|| panic!("no key controller on the display"));
    let handled = controller.emit_by_name::<bool>("key-pressed", &[&key, &0_u32, &modifiers]);
    super::drained();
    handled
}

/// The display after a key pressed on an equation of `text`, once any solve
/// it started has ended, and whether the display took the key.
fn after_key(window: &Window, text: &str, key: Key, modifiers: ModifierType) -> (bool, String) {
    let equation = super::on(window).equation();
    equation.clear();
    equation.set_text(text);
    super::drained();
    let handled = display_key(&super::on(window).display(), key, modifiers);
    super::solved(&equation);
    (handled, equation.display())
}

/// The cursor's offset in the equation, in characters.
fn cursor_offset(equation: &Equation) -> i32 {
    let buffer = equation.buffer();
    buffer.iter_at_mark(&buffer.get_insert()).offset()
}

/// Escape clears the display, and so does Control+Delete.
pub(crate) fn display_cleared() {
    let window = super::window(View::Basic);
    assert_eq!(
        after_key(&window, "12", Key::Escape, PLAIN),
        (true, String::new())
    );
    assert_eq!(
        after_key(&window, "12", Key::Delete, CONTROL),
        (true, String::new())
    );
    // Alt+Escape is not the clearing key, and is left to the view.
    assert_eq!(
        after_key(&window, "12", Key::Escape, ALT),
        (false, "12".to_owned())
    );
    window.destroy();
}

/// Return, the keypad's Enter, `=` and the keypad's `=` solve; `=` after a
/// variable's name or a function's head is left to the view, to be typed.
pub(crate) fn display_solved_or_defined() {
    let window = super::window(View::Scientific);
    for key in [Key::Return, Key::KP_Enter, Key::equal, Key::KP_Equal] {
        assert_eq!(
            after_key(&window, "2+3", key, PLAIN),
            (true, "5".to_owned()),
            "{key:?}"
        );
    }
    for head in ["x", "_width", "f(x)", "g(a;b) "] {
        assert_eq!(
            after_key(&window, head, Key::equal, PLAIN),
            (false, head.to_owned())
        );
    }
    assert!(display_module::is_definition("f(x)"));
    assert!(display_module::is_definition("Area_b"));
    assert!(!display_module::is_definition("2+3"));
    assert!(!display_module::is_definition("f(x"));
    assert!(!display_module::is_definition("f(x)+1"));
    assert!(!display_module::is_definition("f(x+1)"));
    assert!(!display_module::is_definition(""));
    window.destroy();
}

/// The keypad's keys with Num Lock off are its digits, its Delete the
/// radix; each radix key writes the radix.
pub(crate) fn display_keypad_and_radix() {
    let window = super::window(View::Scientific);
    let radix = super::on(&window).equation().radix();
    let pad = [
        (Key::KP_Insert, Key::_0),
        (Key::KP_End, Key::_1),
        (Key::KP_Down, Key::_2),
        (Key::KP_Page_Down, Key::_3),
        (Key::KP_Left, Key::_4),
        (Key::KP_Begin, Key::_5),
        (Key::KP_Right, Key::_6),
        (Key::KP_Home, Key::_7),
        (Key::KP_Up, Key::_8),
        (Key::KP_Page_Up, Key::_9),
        (Key::KP_Delete, Key::period),
    ];
    for (key, meant) in pad {
        assert_eq!(display_module::keypad_digit(key), Some(meant), "{key:?}");
    }
    assert_eq!(display_module::keypad_digit(Key::KP_5), None);
    // A digit without a modifier is the view's to type; with Control it is
    // raised, read from the keypad's key as from the digit's.
    assert_eq!(
        after_key(&window, "2", Key::KP_Down, PLAIN),
        (false, "2".to_owned())
    );
    assert_eq!(
        after_key(&window, "2", Key::KP_Home, CONTROL),
        (true, "2\u{2077}".to_owned())
    );
    for key in [
        Key::KP_Delete,
        Key::KP_Decimal,
        Key::KP_Separator,
        Key::period,
        Key::decimalpoint,
        Key::comma,
    ] {
        assert_eq!(
            after_key(&window, "2", key, PLAIN),
            (true, format!("2{radix}")),
            "{key:?}"
        );
    }
    window.destroy();
}

/// The operator keys write their signs, `-` the subtraction's.
pub(crate) fn display_operator_signs() {
    let window = super::window(View::Scientific);
    let signs = [
        (Key::asterisk, "\u{d7}"),
        (Key::slash, "\u{f7}"),
        (Key::less, "<"),
        (Key::greater, ">"),
        (Key::apostrophe, "\u{2032}"),
        (Key::quotedbl, "\u{2033}"),
        (Key::minus, "\u{2212}"),
    ];
    for (key, sign) in signs {
        assert_eq!(
            after_key(&window, "2", key, PLAIN),
            (true, format!("2{sign}")),
            "{key:?}"
        );
    }
    // A letter is the view's, to be typed as part of a name.
    assert_eq!(
        after_key(&window, "2", Key::a, PLAIN),
        (false, "2".to_owned())
    );
    window.destroy();
}

/// In base 16 a letter from A to F is a digit, in either case; a decimal
/// digit and any base but 16 leave the key to the view.
pub(crate) fn display_hexadecimal_letters() {
    let window = super::window(View::Programming);
    let equation = super::on(&window).equation();
    equation.set_number_base(16);
    assert_eq!(
        after_key(&window, "1", Key::a, PLAIN),
        (true, "1A".to_owned())
    );
    assert_eq!(
        after_key(&window, "1", Key::F, PLAIN),
        (true, "1F".to_owned())
    );
    assert_eq!(
        after_key(&window, "1", Key::_5, PLAIN),
        (false, "1".to_owned())
    );
    assert_eq!(
        after_key(&window, "1", Key::g, PLAIN),
        (false, "1".to_owned())
    );
    equation.set_number_base(10);
    assert_eq!(
        after_key(&window, "1", Key::a, PLAIN),
        (false, "1".to_owned())
    );
    window.destroy();
}

/// Each Control key's sign, Control+E's exponent, and Control+O the
/// degree sign outside the programming view only; Control+F, Control+P and
/// Control+R, upstream's factors, pi and square root, are the desktop's
/// Find, Print and Refresh (R23.9), and left to the window.
pub(crate) fn display_control_signs() {
    let window = super::window(View::Scientific);
    let display = super::on(&window).display();
    let signs = [
        (Key::bracketleft, "\u{2308}"),
        (Key::bracketright, "\u{2309}"),
        (Key::i, "\u{207b}\u{b9}"),
        (Key::u, "\u{b5}"),
        (Key::minus, "\u{207b}"),
        (Key::apostrophe, "\u{b0}"),
        (Key::o, "\u{b0}"),
    ];
    for (key, sign) in signs {
        assert_eq!(
            after_key(&window, "2", key, CONTROL),
            (true, format!("2{sign}")),
            "{key:?}"
        );
    }
    assert_eq!(
        after_key(&window, "2", Key::e, CONTROL),
        (true, "2\u{d7}10".to_owned())
    );
    assert_eq!(cursor_offset(&super::on(&window).equation()), 4);
    // A Control key of no sign is left to the view and the window.
    for key in [Key::a, Key::f, Key::p, Key::r] {
        assert_eq!(
            after_key(&window, "2", key, CONTROL),
            (false, "2".to_owned()),
            "{key:?}"
        );
    }
    display.set_programming(true);
    assert_eq!(
        after_key(&window, "2", Key::o, CONTROL),
        (false, "2".to_owned())
    );
    display.set_programming(false);
    window.destroy();
}

/// Alt+[ and Alt+] write the floor's brackets; Alt+Left and Alt+Right walk
/// the history's equations, and past the last return what the display held.
pub(crate) fn display_alt_keys() {
    let window = super::window(View::Basic);
    let equation = super::on(&window).equation();
    assert_eq!(
        after_key(&window, "2", Key::bracketleft, ALT),
        (true, "2\u{230a}".to_owned())
    );
    assert_eq!(
        after_key(&window, "2", Key::bracketright, ALT),
        (true, "2\u{230b}".to_owned())
    );
    for text in ["1+1", "2+3"] {
        equation.clear();
        equation.set_text(text);
        equation.solve();
        super::solved(&equation);
    }
    assert_eq!(equation.display(), "5");
    let display = super::on(&window).display();
    let walk = |key: Key| {
        assert!(display_key(&display, key, ALT), "{key:?}");
        equation.display()
    };
    assert_eq!(walk(Key::Left), "2+3");
    assert_eq!(walk(Key::Left), "1+1");
    assert_eq!(walk(Key::Right), "2+3");
    assert_eq!(walk(Key::Right), "5");
    window.destroy();
}

/// Control and a digit raise it, Alt lowers it, as the superscript and
/// subscript number modes do without a modifier; trailing spaces go first
/// unless a selection is replaced.
pub(crate) fn display_raised_and_lowered() {
    let window = super::window(View::Scientific);
    let equation = super::on(&window).equation();
    for (digit, key) in [
        Key::_0,
        Key::_1,
        Key::_2,
        Key::_3,
        Key::_4,
        Key::_5,
        Key::_6,
        Key::_7,
        Key::_8,
        Key::_9,
    ]
    .into_iter()
    .enumerate()
    {
        let raised = [
            "\u{2070}", "\u{b9}", "\u{b2}", "\u{b3}", "\u{2074}", "\u{2075}", "\u{2076}",
            "\u{2077}", "\u{2078}", "\u{2079}",
        ][digit];
        let lowered = char::from_u32(0x2080 + u32::try_from(digit).unwrap_or(0))
            .unwrap_or_else(|| panic!("no subscript {digit}"));
        assert_eq!(
            after_key(&window, "x", key, CONTROL),
            (true, format!("x{raised}"))
        );
        assert_eq!(
            after_key(&window, "x", key, ALT),
            (true, format!("x{lowered}"))
        );
    }
    assert_eq!(
        after_key(&window, "2 ", Key::_3, CONTROL),
        (true, "2\u{b3}".to_owned())
    );
    assert_eq!(
        after_key(&window, "2", Key::KP_3, ALT),
        (true, "2\u{2083}".to_owned())
    );
    assert_eq!(
        after_key(&window, "2", Key::a, ALT),
        (false, "2".to_owned())
    );
    // A selection is replaced by the raised digit.
    equation.clear();
    equation.set_text("12");
    let buffer = equation.buffer();
    buffer.select_range(&buffer.iter_at_offset(1), &buffer.end_iter());
    assert!(equation.has_selection());
    assert!(display_key(&super::on(&window).display(), Key::_4, CONTROL));
    assert_eq!(equation.display(), "1\u{2074}");
    equation.clear();
    equation.set_number_mode(NumberMode::Superscript);
    assert!(display_key(&super::on(&window).display(), Key::_2, PLAIN));
    equation.set_number_mode(NumberMode::Subscript);
    assert!(display_key(&super::on(&window).display(), Key::KP_8, PLAIN));
    assert_eq!(equation.display(), "\u{b2}\u{2088}");
    equation.set_number_mode(NumberMode::Normal);
    window.destroy();
}

/// A key pressed while a solve runs is taken and does nothing, and the
/// spinner turns meanwhile.
pub(crate) fn display_ignored_while_solving() {
    let window = super::window(View::Basic);
    let equation = super::on(&window).equation();
    let display = super::on(&window).display();
    equation.set_text("6\u{d7}7");
    equation.solve();
    assert!(equation.in_solve());
    assert!(spinner(&display).is_visible());
    assert_eq!(status_view(&display).left_margin(), 0);
    let controllers = equation_view(&display).observe_controllers();
    let controller = (0..controllers.n_items())
        .find_map(|position| {
            controllers
                .item(position)
                .and_downcast::<gtk::EventControllerKey>()
        })
        .unwrap_or_else(|| panic!("no key controller"));
    // Emitted before the main context runs, so that the solve still runs.
    assert!(controller.emit_by_name::<bool>("key-pressed", &[&Key::_1, &0_u32, &PLAIN]));
    super::solved(&equation);
    assert_eq!(equation.display(), "42");
    assert!(!spinner(&display).is_visible());
    assert_eq!(status_view(&display).left_margin(), 12);
    window.destroy();
}

/// A vertical wheel scrolls the equation sideways by a step; a horizontal
/// or a still one is left to the scrolled window.
pub(crate) fn display_scrolled() {
    let window = super::window(View::Basic);
    super::on(&window)
        .equation()
        .set_text(&"1234567890".repeat(20));
    super::drained();
    let display = super::on(&window).display();
    let scrolled = super::descendants(display.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::ScrolledWindow>().ok())
        .unwrap_or_else(|| panic!("no scrolled window"));
    let controllers = scrolled.observe_controllers();
    let controller = (0..controllers.n_items())
        .filter_map(|position| {
            controllers
                .item(position)
                .and_downcast::<gtk::EventControllerScroll>()
        })
        .find(|controller| controller.flags() == gtk::EventControllerScrollFlags::BOTH_AXES)
        .unwrap_or_else(|| panic!("no scroll controller of the display"));
    let adjustment = scrolled.hadjustment();
    assert!(adjustment.upper() - adjustment.page_size() > adjustment.step_increment());
    adjustment.set_value(0.0);
    let scroll = |dx: f64, dy: f64| controller.emit_by_name::<bool>("scroll", &[&dx, &dy]);
    assert!(scroll(0.0, 1.0));
    assert!((adjustment.value() - adjustment.step_increment()).abs() < f64::EPSILON);
    assert!(!scroll(0.0, 0.0));
    assert!(!scroll(1.0, 1.0));
    assert!((adjustment.value() - adjustment.step_increment()).abs() < f64::EPSILON);
    window.destroy();
}

/// The backspace key deletes before the cursor; pasting into the view
/// pastes the clipboard's text through the equation.
pub(crate) fn display_backspace_and_paste() {
    let window = super::window(View::Basic);
    let equation = super::on(&window).equation();
    let display = super::on(&window).display();
    equation.set_text("123");
    backspace_button(&display).emit_clicked();
    super::drained();
    assert_eq!(equation.display(), "12");
    display.clipboard().set_text("45");
    equation_view(&display).emit_by_name::<()>("paste-clipboard", &[]);
    super::drained();
    assert_eq!(equation.display(), "1245");
    // The display's focus is the equation's.
    assert!(display.grab_focus());
    assert_eq!(
        gtk::prelude::GtkWindowExt::focus(&window),
        Some(equation_view(&display).upcast())
    );
    window.destroy();
}

/// With the on-screen keyboard the backspace key hides and the view keeps
/// a margin for it, on the side the text ends; without, the reverse.
pub(crate) fn display_on_screen_keyboard() {
    let window = super::window(View::Basic);
    let display = super::on(&window).display();
    let view = equation_view(&display);
    let backspace = backspace_button(&display);
    display.set_enable_osk(true);
    assert!(!view.input_hints().contains(gtk::InputHints::INHIBIT_OSK));
    assert!(view.input_hints().contains(gtk::InputHints::NO_EMOJI));
    assert_eq!(view.right_margin(), 14);
    assert!(!backspace.is_visible());
    display.set_enable_osk(false);
    assert!(view.input_hints().contains(gtk::InputHints::INHIBIT_OSK));
    assert_eq!(view.right_margin(), 0);
    assert!(backspace.is_visible());
    let left = view.left_margin();
    gtk::Widget::set_default_direction(gtk::TextDirection::Rtl);
    display.set_enable_osk(true);
    let rtl_margin = view.left_margin();
    display.set_enable_osk(false);
    let rtl_cleared = view.left_margin();
    gtk::Widget::set_default_direction(gtk::TextDirection::Ltr);
    view.set_left_margin(left);
    assert_eq!((rtl_margin, rtl_cleared), (14, 0));
    assert_eq!(view.right_margin(), 0);
    super::drained();
    window.destroy();
}

/// A failure is said in the status line and marks the display; a
/// programming window shows the other bases there; a plain one nothing.
pub(crate) fn display_status_line() {
    let window = super::window(View::Programming);
    let equation = super::on(&window).equation();
    let display = super::on(&window).display();
    super::keyed(&window, "10");
    let label = equation.base_label();
    assert_ne!(label, "");
    assert_eq!(status_text(&display), label);
    assert!(!display.has_css_class("error"));
    display.set_programming(false);
    assert_eq!(status_text(&display), "");
    display.set_programming(true);
    assert_eq!(status_text(&display), label);
    equation.clear();
    equation.set_text("1\u{f7}0");
    equation.solve();
    super::solved(&equation);
    assert_eq!(status_text(&display), "Division by zero is undefined");
    assert!(display.has_css_class("error"));
    equation.clear();
    super::drained();
    assert!(!display.has_css_class("error"));
    assert_eq!(status_text(&display), equation.base_label());
    window.destroy();
}

/// A display not yet given an equation takes no key, deletes nothing and
/// shows no status.
pub(crate) fn display_unattached() {
    super::registered();
    let display: Display = glib::Object::new();
    display.set_programming(true);
    assert_eq!(status_text(&display), "");
    // Outside a window the backspace key finds no action and is
    // insensitive: the action itself is run.
    WidgetExt::activate_action(&display, "display.backspace", None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert!(!display_key(&display, Key::Escape, PLAIN));
    assert!(!display.has_css_class("error"));
}

/// A display outside a window takes Alt+Left and Alt+Right, and has no
/// history for them to walk.
pub(crate) fn display_outside_a_window() {
    let display: Display = glib::Object::new();
    let equation = Equation::new(&atomos_calculator::names::Names::new(
        atomos_calculator_model::equation::Settings::default(),
    ));
    display.attach(&equation, &super::fresh_settings());
    equation.set_text("12");
    assert!(display_key(&display, Key::Left, ALT));
    assert!(display_key(&display, Key::Right, ALT));
    assert_eq!(equation.display(), "12");
    assert!(display_key(&display, Key::Escape, PLAIN));
    assert_eq!(equation.display(), "");
}

/// The titles of the providers a list holds.
fn provider_titles(providers: &[sourceview5::CompletionProvider]) -> Vec<String> {
    providers
        .iter()
        .map(|provider| provider.title().map_or_else(String::new, String::from))
        .collect()
}

/// The settings' enabled completions are the completion's providers, as
/// they change.
pub(crate) fn display_enabled_completions() {
    let window = super::window(View::Scientific);
    let settings = window.settings();
    let completion = equation_view(&super::on(&window).display()).completion();
    let added = Rc::new(RefCell::new(Vec::new()));
    let removed = Rc::new(RefCell::new(Vec::new()));
    let adding = Rc::clone(&added);
    completion
        .connect_provider_added(move |_, provider| adding.borrow_mut().push(provider.clone()));
    let removing = Rc::clone(&removed);
    completion
        .connect_provider_removed(move |_, provider| removing.borrow_mut().push(provider.clone()));
    let enable = |names: &[&str]| {
        added.borrow_mut().clear();
        removed.borrow_mut().clear();
        settings
            .set_strv(setting::ENABLED_COMPLETIONS, names)
            .unwrap_or_else(|error| panic!("{}", super::said(&error)));
        super::drained();
        (
            provider_titles(&removed.borrow()),
            provider_titles(&added.borrow()),
        )
    };
    let all = vec![
        "Built-in Keywords".to_owned(),
        "Defined Functions".to_owned(),
        "Defined Variables".to_owned(),
    ];
    assert_eq!(
        enable(&["variable"]),
        (all.clone(), vec!["Defined Variables".to_owned()])
    );
    assert_eq!(
        enable(&["function", "currency"]),
        (
            vec!["Defined Variables".to_owned()],
            vec!["Defined Functions".to_owned()]
        )
    );
    assert_eq!(
        enable(&[]),
        (vec!["Defined Functions".to_owned()], Vec::new())
    );
    assert_eq!(
        enable(&["variable", "builtin", "function"]),
        (Vec::new(), all)
    );
    window.destroy();
}

/// What the completion's list shows: each row's typed text, the comment
/// on the selected row, and the list box of the rows.
struct CompletionShown {
    /// The rows' typed texts, in order.
    labels: Vec<String>,
    /// The comment the list shows beside its selected row.
    comment: String,
    /// The list box.
    listbox: gtk::Widget,
}

/// The completion's list for `typed`, with only the `kind` provider.
fn completion_list(window: &Window, kind: &str, typed: &str) -> CompletionShown {
    window
        .settings()
        .set_strv(setting::ENABLED_COMPLETIONS, [kind])
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let equation = super::on(window).equation();
    equation.clear();
    equation.set_text(typed);
    super::drained();
    let view = equation_view(&super::on(window).display());
    // The completion's own `show` asks for the view's focus, which a
    // window of the headless display does not get; its signal is what the
    // keys' binding emits.
    view.completion().emit_show();
    // The list box fills its rows on a frame clock tick, not on an idle, so
    // a drained main context can still show the rows of the list before --
    // which a prefix alone does not tell apart from the new ones, "sin"
    // after "sin". The context `show` made is the list box's at once; the
    // list is the one for the typed word once that context has stopped
    // populating and the rows show its first page of proposals.
    let context = completion_shown(&view)
        .listbox
        .property::<sourceview5::CompletionContext>("context");
    let page = view.completion().page_size();
    super::until("the completion's rows for the typed prefix", || {
        !context.is_busy() && completion_shown(&view).labels == first_labels(&context, page)
    });
    completion_shown(&view)
}

/// The labels of the first `page` proposals of `context`.
fn first_labels(context: &sourceview5::CompletionContext, page: u32) -> Vec<String> {
    (0..context.n_items().min(page))
        .filter_map(|position| context.item(position).and_downcast::<CompletionProposal>())
        .map(|proposal| proposal.label())
        .collect()
}

/// What the completion's list of `view` shows now.
fn completion_shown(view: &sourceview5::View) -> CompletionShown {
    let widgets = super::descendants(view.upcast_ref());
    let listbox = widgets
        .iter()
        .find(|widget| widget.type_().name() == "GtkSourceCompletionListBox")
        .unwrap_or_else(|| panic!("no completion list"))
        .clone();
    let texts = |within: &gtk::Widget, column: sourceview5::CompletionColumn| {
        super::descendants(within)
            .into_iter()
            .filter(WidgetExt::is_visible)
            .filter_map(|widget| widget.downcast::<sourceview5::CompletionCell>().ok())
            .filter(|cell| cell.column() == column)
            .filter_map(|cell| cell.text().map(String::from))
            .collect::<Vec<String>>()
    };
    let labels = widgets
        .iter()
        .filter(|widget| widget.type_().name() == "GtkSourceCompletionListBoxRow")
        .filter(|row| row.is_visible())
        .flat_map(|row| texts(row, sourceview5::CompletionColumn::TypedText))
        .collect();
    let comment = texts(view.upcast_ref(), sourceview5::CompletionColumn::Comment).concat();
    CompletionShown {
        labels,
        comment,
        listbox,
    }
}

/// Return on the completion's list activates its selected, first, row.
fn activate_first(listbox: &gtk::Widget) {
    let controllers = listbox.observe_controllers();
    let controller = (0..controllers.n_items())
        .find_map(|position| {
            controllers
                .item(position)
                .and_downcast::<gtk::EventControllerKey>()
        })
        .unwrap_or_else(|| panic!("no key controller on the completion list"));
    assert!(controller.emit_by_name::<bool>("key-pressed", &[&Key::Return, &0_u32, &PLAIN]));
    super::drained();
}

/// Each provider proposes the names a typed prefix begins, and its
/// activation completes the name; a function's brackets take the cursor.
pub(crate) fn display_completed() {
    let window = super::window(View::Scientific);
    let equation = super::on(&window).equation();
    super::keyed(&window, "7");
    equation.store("width");
    super::drained();
    let shown = completion_list(&window, "builtin", "t");
    assert_eq!(
        (shown.labels, shown.comment.as_str()),
        (vec!["to".to_owned()], "to")
    );
    activate_first(&shown.listbox);
    assert_eq!(
        (equation.display(), cursor_offset(&equation)),
        ("to".to_owned(), 2)
    );
    // A variable's name is proposed in its own case only, as upstream.
    assert_eq!(
        completion_provider::matches(Kind::Variable, "Wi", Some(&equation)),
        Vec::<(String, String)>::new()
    );
    let shown = completion_list(&window, "variable", "wi");
    assert_eq!(
        (shown.labels, shown.comment.as_str()),
        (vec!["width".to_owned()], "width=7")
    );
    activate_first(&shown.listbox);
    assert_eq!(
        (equation.display(), cursor_offset(&equation)),
        ("width".to_owned(), 5)
    );
    let shown = completion_list(&window, "function", "sin");
    assert_eq!(
        shown.labels,
        [
            "sin()",
            "sinh()",
            "sinh\u{207b}\u{b9}()",
            "sin\u{207b}\u{b9}()"
        ]
    );
    assert_eq!(shown.comment, "Sine");
    activate_first(&shown.listbox);
    assert_eq!(
        (equation.display(), cursor_offset(&equation)),
        ("sin()".to_owned(), 4)
    );
    // A proposal the word does not begin adds nothing; a function's still
    // puts the cursor before the word's last letter, as upstream.
    let shown = completion_list(&window, "function", "sin");
    let context = shown
        .listbox
        .property::<sourceview5::CompletionContext>("context");
    let provider = CompletionProvider::new(Kind::Function, &equation);
    provider.activate(&context, &CompletionProposal::new("cos()", "Cosine"));
    super::drained();
    assert_eq!(
        (equation.display(), cursor_offset(&equation)),
        ("sin".to_owned(), 2)
    );
    window.destroy();
}

/// Escape with the completion's list open closes the list and keeps the
/// equation; the next Escape clears it.
pub(crate) fn display_completion_escaped() {
    let window = super::window(View::Scientific);
    let display = super::on(&window).display();
    let equation = super::on(&window).equation();
    let CompletionShown {
        labels, listbox, ..
    } = completion_list(&window, "function", "co");
    assert!(
        labels.iter().all(|label| label.starts_with("co")),
        "{labels:?}"
    );
    assert_ne!(labels, Vec::<String>::new());
    assert!(listbox.is_drawable());
    assert!(display_key(&display, Key::Escape, PLAIN));
    assert_eq!(equation.display(), "co");
    assert!(!listbox.is_drawable());
    assert!(display_key(&display, Key::Escape, PLAIN));
    assert_eq!(equation.display(), "");
    window.destroy();
}

/// A proposal of a type that is not the Calculator's.
mod foreign {
    glib::wrapper! {
        /// A proposal of another program's.
        pub(crate) struct Foreign(ObjectSubclass<imp::Foreign>)
            @implements sourceview5::CompletionProposal;
    }

    /// Its subclass.
    mod imp {
        use glib::subclass::prelude::*;
        use sourceview5::subclass::prelude::*;

        /// A proposal of another program's.
        #[derive(Debug, Default)]
        pub(crate) struct Foreign;

        #[glib::object_subclass]
        impl ObjectSubclass for Foreign {
            const NAME: &'static str = "AtomosCalculatorTestForeignProposal";
            type Type = super::Foreign;
            type Interfaces = (sourceview5::CompletionProposal,);
        }

        impl ObjectImpl for Foreign {}

        impl CompletionProposalImpl for Foreign {}
    }
}

/// The labels of a list of proposals.
fn proposal_labels(model: &gio::ListModel) -> Vec<String> {
    (0..model.n_items())
        .filter_map(|position| model.item(position).and_downcast::<CompletionProposal>())
        .map(|proposal| proposal.label())
        .collect()
}

/// A context of the display's completion made outside it: it has no word's
/// bounds, and its word is what the buffer selects.
fn detached_context(window: &Window) -> sourceview5::CompletionContext {
    sourceview5::CompletionContext::builder()
        .completion(&equation_view(&super::on(window).display()).completion())
        .build()
}

/// A provider's proposals in a context.
fn populated(
    provider: &CompletionProvider,
    context: &sourceview5::CompletionContext,
) -> gio::ListModel {
    glib::MainContext::default()
        .block_on(provider.populate_future(context))
        .unwrap_or_else(|error| panic!("{}", super::said(&error)))
}

/// A provider's title, priority, trigger and keys; its proposals and their
/// filter.
pub(crate) fn display_provider_interface() {
    let window = super::window(View::Scientific);
    let equation = super::on(&window).equation();
    let context = detached_context(&window);
    let [builtin, function, variable] =
        Kind::ALL.map(|kind| CompletionProvider::new(kind, &equation));
    assert_eq!(
        Kind::ALL.map(Kind::word),
        ["builtin", "function", "variable"]
    );
    assert_eq!(
        [&builtin, &function, &variable].map(|provider| provider.title().map(String::from)),
        [
            Some("Built-in Keywords".to_owned()),
            Some("Defined Functions".to_owned()),
            Some("Defined Variables".to_owned())
        ]
    );
    assert_eq!(
        [&builtin, &function, &variable].map(|provider| provider.priority(&context)),
        [4, 0, 3]
    );
    let proposal = CompletionProposal::new("sin()", "Sine");
    assert!(!function.is_trigger(&equation.buffer().start_iter(), 's'));
    for (key, activates) in [
        (Key::Return, true),
        (Key::KP_Enter, true),
        (Key::Tab, false),
    ] {
        assert_eq!(
            function.key_activates(&context, &proposal, key.into_glib(), PLAIN),
            activates
        );
    }
    // A context made outside a completion has no word: every proposal.
    assert_eq!(
        proposal_labels(&populated(&builtin, &context)),
        ["in", "to"]
    );
    let functions = populated(&function, &context);
    assert!(functions.n_items() > 20, "{}", functions.n_items());
    assert_eq!(
        proposal_labels(&populated(&variable, &context)),
        Vec::<String>::new()
    );
    // A word is what the buffer selects, then; refiltering keeps the
    // proposals it begins, in any case.
    equation.set_text("SIN");
    let buffer = equation.buffer();
    buffer.select_range(&buffer.start_iter(), &buffer.end_iter());
    assert_eq!(context.word(), "SIN");
    function.refilter(&context, &functions);
    assert_eq!(
        proposal_labels(&functions),
        [
            "sin()",
            "sinh()",
            "sinh\u{207b}\u{b9}()",
            "sin\u{207b}\u{b9}()"
        ]
    );
    // A model the provider did not make is left as it is.
    let plain = gio::ListStore::new::<CompletionProposal>();
    plain.append(&proposal);
    function.refilter(&context, &plain);
    assert_eq!(plain.n_items(), 1);
    window.destroy();
}

/// A proposal's typed text and comment in their cells; a foreign proposal
/// and a context without a word's bounds left alone; no proposals without
/// an equation.
pub(crate) fn display_provider_cells_and_strangers() {
    let window = super::window(View::Scientific);
    let equation = super::on(&window).equation();
    let context = detached_context(&window);
    let function = CompletionProvider::new(Kind::Function, &equation);
    let proposal = CompletionProposal::new("sin()", "Sine");
    // The typed text and the comment are the proposal's; no other column.
    let cell = |column| {
        sourceview5::CompletionCell::builder()
            .column(column)
            .build()
    };
    let typed = cell(sourceview5::CompletionColumn::TypedText);
    let comment = cell(sourceview5::CompletionColumn::Comment);
    let icon = cell(sourceview5::CompletionColumn::Icon);
    for shown in [&typed, &comment, &icon] {
        function.display(&context, &proposal, shown);
    }
    assert_eq!(typed.text().as_deref(), Some("sin()"));
    assert_eq!(comment.text().as_deref(), Some("Sine"));
    assert_eq!(icon.text(), None);
    let foreign: foreign::Foreign = glib::Object::new();
    let untouched = cell(sourceview5::CompletionColumn::TypedText);
    function.display(&context, &foreign, &untouched);
    assert_eq!(untouched.text(), None);
    // Without a word's bounds, or of a foreign proposal, an activation
    // changes nothing.
    equation.clear();
    equation.set_text("s");
    function.activate(&context, &proposal);
    function.activate(&context, &foreign);
    super::drained();
    assert_eq!(equation.display(), "s");
    // Without an equation, a function or variable provider proposes nothing.
    assert_eq!(
        completion_provider::matches(Kind::Builtin, "I", None),
        [("in".to_owned(), "in".to_owned())]
    );
    assert_eq!(
        completion_provider::matches(Kind::Function, "s", None),
        Vec::<(String, String)>::new()
    );
    assert_eq!(
        completion_provider::matches(Kind::Variable, "", None),
        Vec::<(String, String)>::new()
    );
    let orphan = {
        let gone = Equation::new(&atomos_calculator::names::Names::new(
            atomos_calculator_model::equation::Settings::default(),
        ));
        CompletionProvider::new(Kind::Function, &gone)
    };
    assert_eq!(
        proposal_labels(&populated(&orphan, &context)),
        Vec::<String>::new()
    );
    window.destroy();
}
