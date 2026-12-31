// SPDX-License-Identifier: GPL-3.0-or-later

//! The top bar: the clock (example-based tests against gnome-desktop's
//! format, finished as the shell's clock finishes it) and the time the
//! window's clock shows, and the power menu against logind played on the
//! run's system bus (the oracle: what logind is asked, and that it is asked
//! only for what it allows outright and the person confirmed).

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::{BUS, answered_through};
use atomos_greeter::clock;
use atomos_greeter::power::{Act, LOGIND};
use atomos_greeter::window::{GROUP, Journal, Window};
use atomos_journal::Priority;
use atomos_journal::message::greeter::GREETER_POWER_ACTION_REFUSED;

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
            "top_bar::the_window_shows_its_clock_s_time",
            the_window_shows_its_clock_s_time,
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

/// The top bar's clock says the time of the clock the window follows.
fn the_window_shows_its_clock_s_time() {
    let window = window();
    assert_eq!(window.clock_label().label(), "Dec 22\u{2002}09\u{2236}41");
    window.destroy();
}

/// The power menu offered by `logind` to a window, what goes wrong said
/// to `said`; and the connection it asks logind on, from which a test
/// pings logind or the bus to take in what they answered
/// (`answered_through`).
fn offered(said: &Said) -> (Window, gio::DBusConnection) {
    let window = window();
    let journal: Journal = said.journal();
    let bus = connection();
    window.offer_power(&bus, &journal);
    (window, bus)
}

fn only_what_logind_allows_is_offered() {
    // `challenge` is an administrator's question the greeter has no agent
    // to ask: not offered; `yes` is.
    let _logind = Logind::start("yes", "challenge");
    let said = Said::default();
    let (window, bus) = offered(&said);
    until("power off is offered", || window.offers(Act::PowerOff));
    // Both of logind's answers taken in: the second offers nothing.
    answered_through(&bus, LOGIND);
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
    // What the greeter asked of logind has reached it by its pings' answers.
    answered_through(&bus, LOGIND);
    assert!(logind.done.borrow().is_empty());
    // Confirmed: asked, without interaction.
    WidgetExt::activate_action(&window, &format!("{GROUP}.restart"), None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    respond(&window, "Restart");
    until("logind is asked", || !logind.done.borrow().is_empty());
    assert_eq!(*logind.done.borrow(), [("Reboot".to_owned(), false)]);
    // Its answer taken in: nothing is said of it.
    answered_through(&bus, LOGIND);
    assert_eq!(said.entries(), []);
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
    until("the refusal is said", || !said.entries().is_empty());
    // An entry of the refusal, naming the action asked and logind's why:
    // the D-Bus error's name, the text logind gave withheld as every
    // error of GLib's is (CONTRIBUTING §12d).
    let entries = said.entries();
    assert_eq!(said.said(), [GREETER_POWER_ACTION_REFUSED.name]);
    assert_eq!(entries[0].priority, Priority::Error);
    assert!(
        entries[0].text.contains("power-off")
            && entries[0]
                .text
                .ends_with(": org.freedesktop.login1.BlockedByInhibitor (its text withheld)")
            && !entries[0].text.contains("refused by the test"),
        "{entries:?}"
    );
    window.destroy();
}

fn without_logind_nothing_is_offered() {
    let said = Said::default();
    let (window, bus) = offered(&said);
    // Both questions refused by the bus in logind's place, and taken in.
    answered_through(&bus, BUS);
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
