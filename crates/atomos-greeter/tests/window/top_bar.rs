// SPDX-License-Identifier: GPL-3.0-or-later

//! The top bar: the clock (example-based tests against gnome-desktop's
//! format, finished as the shell's clock finishes it), the accessibility
//! menu (each switch held to the style class it gives), and the power menu
//! against logind played on the run's system bus (the oracle: what logind is
//! asked, and that it is asked only for what it allows outright and the
//! person confirmed).

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_greeter::clock;
use atomos_greeter::power::Act;
use atomos_greeter::window::{GROUP, HIGH_CONTRAST, Journal, LARGE_TEXT, Window};
use atomos_journal::Priority;

use crate::fakes::{Logind, Said, connection, fixed_clock, styled};
use crate::{descendants, drained, until};

pub(crate) fn top_bar_tests() -> Vec<Test> {
    vec![
        Test::new("top_bar::the_clock_says_the_time", the_clock_says_the_time),
        Test::new(
            "top_bar::the_clock_is_set_at_each_minute",
            the_clock_is_set_at_each_minute,
        ),
        Test::new(
            "top_bar::the_window_has_the_stopper_of_the_motion_gtk_makes_up",
            motion_stopped,
        ),
        Test::new(
            "top_bar::larger_text_and_high_contrast_are_switched",
            larger_text_and_high_contrast_are_switched,
        ),
        Test::new(
            "top_bar::only_what_logind_allows_is_offered",
            only_what_logind_allows_is_offered,
        ),
        Test::new(
            "top_bar::power_off_is_confirmed_then_asked",
            power_off_is_confirmed_then_asked,
        ),
        Test::new(
            "top_bar::a_refusal_is_said_to_the_journal",
            a_refusal_is_said_to_the_journal,
        ),
        Test::new(
            "top_bar::without_logind_nothing_is_offered",
            without_logind_nothing_is_offered,
        ),
    ]
}

/// Tuesday, 22 December 2026, `hour`:`minute`:`second`, UTC.
fn at(hour: i32, minute: i32, second: f64) -> glib::DateTime {
    glib::DateTime::from_utc(2026, 12, 22, hour, minute, second)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn the_clock_says_the_time() {
    // gnome-desktop's "%b %-e_%R": the underscore an en space, the colon a
    // ratio sign.
    assert_eq!(
        clock::written(&at(9, 41, 0.0), "%b %-e_%R"),
        "Dec 22\u{2002}09\u{2236}41"
    );
    // A translation GLib cannot write is written in English.
    assert_eq!(
        clock::written(&at(23, 5, 0.0), "%Q"),
        "Dec 22\u{2002}23\u{2236}05"
    );
    assert_eq!(clock::face(&at(0, 0, 0.0)), "Dec 22\u{2002}00\u{2236}00");
    // The machine's clock says a time.
    assert!(clock::system()().is_some());
}

fn the_clock_is_set_at_each_minute() {
    // A clock half a second before a minute's end is asked again at it.
    let asked = Rc::new(Cell::new(0_u32));
    let counting = asked.clone();
    let label = gtk::Label::new(None);
    clock::follow(
        &label,
        Rc::new(move || {
            counting.set(counting.get() + 1);
            Some(at(9, 41, 59.5))
        }),
    );
    assert_eq!(label.label(), "Dec 22\u{2002}09\u{2236}41");
    until("the minute's end", || asked.get() >= 2);
    // A clock that cannot say the time shows nothing.
    let unknown = gtk::Label::new(Some("old"));
    clock::follow(&unknown, Rc::new(|| None));
    assert_eq!(unknown.label(), "");
}

fn window() -> Window {
    styled();
    let window = Window::new();
    window.follow_clock(fixed_clock());
    window.present();
    drained();
    window
}

/// Verifies: M22.426, R22.11. Technique: example. Oracle: the window's
/// own list of controllers: the kit's stopper of GTK's own motion, in the
/// capture phase, once. What it stops is the compositor's GTK test's.
fn motion_stopped() {
    let window = window();
    let stoppers: Vec<gtk::PropagationPhase> = window
        .observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .filter_map(|object| object.downcast::<gtk::EventController>().ok())
        .filter(|controller| {
            controller.name().as_deref() == Some(atomos_desktop_kit::pointer::CONTROLLER)
        })
        .map(|controller| controller.propagation_phase())
        .collect();
    assert_eq!(stoppers, [gtk::PropagationPhase::Capture]);
    window.destroy();
}

fn larger_text_and_high_contrast_are_switched() {
    let window = window();
    assert_eq!(window.clock_label().label(), "Dec 22\u{2002}09\u{2236}41");
    for (action, class) in [("large-text", LARGE_TEXT), ("high-contrast", HIGH_CONTRAST)] {
        let name = format!("{GROUP}.{action}");
        assert!(!window.has_css_class(class));
        WidgetExt::activate_action(&window, &name, None)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drained();
        assert!(window.has_css_class(class), "{action} on");
        WidgetExt::activate_action(&window, &name, None)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drained();
        assert!(!window.has_css_class(class), "{action} off");
    }
    window.destroy();
}

/// The power menu offered by `logind` to a window, what goes wrong said
/// to `said`, and the window's connection to the bus.
fn offered(said: &Said) -> (Window, gio::DBusConnection) {
    let window = window();
    let journal: Journal = said.journal();
    let bus = connection();
    window.offer_power(&bus, &journal);
    (window, bus)
}

/// Waits until a question of the test's own, asked of logind on `bus`
/// after every call the window has made on it so far, is answered -- by
/// logind, or by the bus where nobody owns logind's name. The bus keeps
/// the order of one connection's messages to one destination, the fake
/// logind answers them in that order, and GDBus dispatches the replies on
/// the main context in the order they came: once this answer is in, every
/// earlier call of the window's has reached logind and its answer has been
/// run. The window's own calls are made from futures spawned before this
/// one, which the main context first polls in that order.
fn answered_behind(bus: &gio::DBusConnection) {
    let answered = Rc::new(Cell::new(false));
    let telling = answered.clone();
    let bus = bus.clone();
    glib::MainContext::default().spawn_local(async move {
        let _ = atomos_greeter::power::offered(&bus, Act::Restart).await;
        telling.set(true);
    });
    until("logind's answer behind the window's calls", || {
        answered.get()
    });
}

/// Partition of logind's answers (`yes`, `challenge`); oracle the power
/// module's rule: an act is offered only where logind allows it outright.
/// Restart is held not offered once logind's answer to the window's
/// `CanReboot` has been run ([`answered_behind`]), never after a while.
fn only_what_logind_allows_is_offered() {
    // `challenge` is an administrator's question the greeter has no agent
    // to ask: not offered; `yes` is.
    let _logind = Logind::start("yes", "challenge");
    let said = Said::default();
    let (window, bus) = offered(&said);
    until("power off is offered", || window.offers(Act::PowerOff));
    answered_behind(&bus);
    assert!(!window.offers(Act::Restart));
    window.destroy();
}

/// Answers the confirmation `window` shows by the button labelled `label`.
fn respond(window: &Window, label: &str) {
    until("the confirmation is shown", || {
        window.visible_dialog().is_some()
    });
    let shown = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("a confirmation"));
    descendants(shown.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no button {label}"))
        .emit_clicked();
    drained();
}

/// State transition through the confirmation; oracle the power module's
/// rule: an act is asked of logind only once the person confirmed it, and
/// then without interaction. That a cancel asked nothing is held once a
/// question of the test's own, sent behind anything the cancel could have
/// sent on the same connection, has reached logind ([`answered_behind`]).
fn power_off_is_confirmed_then_asked() {
    let logind = Logind::start("yes", "yes");
    let said = Said::default();
    let (window, bus) = offered(&said);
    until("both are offered", || {
        window.offers(Act::PowerOff) && window.offers(Act::Restart)
    });
    // Cancelled: nothing asked.
    WidgetExt::activate_action(&window, &format!("{GROUP}.power-off"), None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let dialog = window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("a confirmation"));
    assert_eq!(dialog.heading().as_deref(), Some("Power Off"));
    respond(&window, "Cancel");
    answered_behind(&bus);
    assert!(logind.done.borrow().is_empty());
    // Confirmed: asked, without interaction.
    WidgetExt::activate_action(&window, &format!("{GROUP}.restart"), None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    respond(&window, "Restart");
    until("logind is asked", || !logind.done.borrow().is_empty());
    assert_eq!(*logind.done.borrow(), [("Reboot".to_owned(), false)]);
    assert_eq!(said.lines(), []);
    window.destroy();
}

fn a_refusal_is_said_to_the_journal() {
    let logind = Logind::start("yes", "no");
    logind.refusing.set(true);
    let said = Said::default();
    let (window, _bus) = offered(&said);
    until("power off is offered", || window.offers(Act::PowerOff));
    WidgetExt::activate_action(&window, &format!("{GROUP}.power-off"), None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    respond(&window, "Power Off");
    until("the refusal is said", || !said.lines().is_empty());
    let lines = said.lines();
    assert_eq!(lines[0].0, Priority::Error);
    assert!(
        lines[0].1.starts_with("logind did not power-off: ")
            && lines[0].1.contains("refused by the test"),
        "{lines:?}"
    );
    window.destroy();
}

/// Boundary, no logind on the bus; oracle the power module's rule: what
/// logind cannot be asked is not offered. Held once the bus's answers to
/// the window's questions have been run ([`answered_behind`]: the bus
/// itself answers a call to a name nobody owns, in the order it was sent).
fn without_logind_nothing_is_offered() {
    let said = Said::default();
    let (window, bus) = offered(&said);
    answered_behind(&bus);
    assert!(!window.offers(Act::PowerOff) && !window.offers(Act::Restart));
    window.destroy();
    // Every act's names, as the menu and logind know them.
    let named: Vec<_> = Act::ALL
        .iter()
        .map(|act| (act.action(), act.can(), act.method()))
        .collect();
    assert_eq!(
        named,
        [
            ("power-off", "CanPowerOff", "PowerOff"),
            ("restart", "CanReboot", "Reboot")
        ]
    );
}
