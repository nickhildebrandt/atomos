// SPDX-License-Identifier: GPL-3.0-or-later

//! What the window looks like and how it is reached (golden tests of its
//! pictures and accessibility trees -- the oracle: the reference written
//! once and looked at -- and the keys it is worked by): the list of people,
//! a person's prompt, a failure, a wait, German; every control named, and
//! every act reachable from the keyboard alone.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::translation::bind_or_warn;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{pseudolocale, translations};
use atomos_greeter::messages::DOMAIN;
use atomos_greeter::window::{self, BACK_KEY, GROUP, Window};
use atomos_greeter_model::conversation::{Entry, Line, Page, Screen, Shown};
use atomos_greeter_model::people::Person;
use atomos_greeter_model::text;
use atomos_json::json;

use crate::fakes::{Rig, fixed_clock, password, styled};
use crate::{accessible, drained, pictured, until};

pub(crate) fn screen_tests() -> Vec<Test> {
    vec![
        Test::new("screens::the_people_as_drawn", the_people_as_drawn),
        Test::new("screens::the_prompt_as_drawn", the_prompt_as_drawn),
        Test::new("screens::a_failure_as_drawn", a_failure_as_drawn),
        Test::new("screens::a_wait_as_drawn", a_wait_as_drawn),
        Test::new("screens::the_greeter_in_german", the_greeter_in_german),
        Test::new(
            "screens::the_prompt_keeps_r9_7_in_both_pseudo_locales",
            the_prompt_keeps_r9_7_in_both_pseudo_locales,
        ),
        Test::new(
            "screens::every_act_is_reached_by_the_keys",
            every_act_is_reached_by_the_keys,
        ),
        Test::new(
            "screens::a_window_without_a_greeter_does_nothing",
            a_window_without_a_greeter_does_nothing,
        ),
    ]
}

fn the_people_as_drawn() {
    let rig = Rig::listed();
    rig.until_page("people");
    pictured(&rig.window, "people", "window");
    accessible(&rig.window, "people", "tree");
}

fn the_prompt_as_drawn() {
    let rig = Rig::asked();
    pictured(&rig.window, "prompt", "window");
    accessible(&rig.window, "prompt", "tree");
}

fn a_failure_as_drawn() {
    let mut rig = Rig::asked();
    rig.answer("wrong");
    rig.peer.expect("Answer", &json!({"answer": "wrong"}));
    rig.peer
        .refuse("AuthenticationFailed", &json!({"notes": []}));
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    rig.peer.reply(&password());
    rig.until_open();
    until("the failure is said", || rig.warned());
    pictured(&rig.window, "failure", "window");
}

/// A window of its own showing `screen`, its people Alice and Bob: what a
/// screen draws, without the time a greeter's wait counts down.
fn showing(screen: &Screen) -> Window {
    styled();
    let window = Window::default();
    window.follow_clock(fixed_clock());
    window.set_people(&[
        Person {
            account: "alice".to_owned(),
            name: "Alice Example".to_owned(),
        },
        Person {
            account: "bob".to_owned(),
            name: String::new(),
        },
    ]);
    window.present();
    window.show(screen);
    drained();
    window
}

/// Alice's prompt, closed, with `line`.
fn alice_with(line: Line) -> Screen {
    Screen {
        page: Page::Prompt,
        people_open: false,
        person: Some(Person {
            account: "alice".to_owned(),
            name: "Alice Example".to_owned(),
        }),
        entry: Some(Entry {
            hint: Shown::Message(text::PASSWORD),
            secret: true,
            open: false,
        }),
        line: Some(line),
        busy: false,
        back: true,
    }
}

fn a_wait_as_drawn() {
    let window = showing(&alice_with(Line {
        warning: true,
        text: Shown::Waiting(90),
    }));
    assert_eq!(
        window.prompt().message_label().label(),
        "Too many failed attempts. Try again in 1\u{a0}min 30\u{a0}s."
    );
    pictured(&window, "lockout", "window");
    window.destroy();
}

/// Verifies: R9.7. Technique: partition. Oracle: specification (the
/// rulebook's R9.7: nothing cut, the template's messages marked, the
/// layout mirrored).
fn the_prompt_keeps_r9_7_in_both_pseudo_locales() {
    let made = || {
        showing(&alice_with(Line {
            warning: true,
            text: Shown::Waiting(90),
        }))
        .upcast::<gtk::Window>()
    };
    let found = pseudolocale::violations(DOMAIN, Path::new(env!("CARGO_MANIFEST_DIR")), &made);
    // GTK's own password entry keeps its text and its icons where they are
    // from left to right, in either direction; no code of the greeter sets
    // a direction. A departure of GTK's, said and kept in sight.
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("in ar-XB, GtkPasswordEntry password does not mirror GtkText at 0,0 "),
        "{found:?}"
    );
}

fn the_greeter_in_german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    bind_or_warn(DOMAIN, compiled.path());
    let _english = English;
    let window = showing(&alice_with(Line {
        warning: true,
        text: Shown::Message(text::FAILED),
    }));
    let said = window.prompt().message_label().label();
    pictured(&window, "german", "window");
    accessible(&window, "german", "tree");
    window.destroy();
    assert_ne!(said, "Sorry, that didn\u{2019}t work. Please try again.");
}

/// The machine's catalogues bound again when it goes, whatever ended the
/// test: no later test runs in German.
struct English;

impl Drop for English {
    fn drop(&mut self) {
        bind_or_warn(
            DOMAIN,
            Path::new(atomos_desktop_kit::program::LOCALE_DIRECTORY),
        );
    }
}

/// The action the window's shortcut for `key` names.
fn shortcut(window: &Window, key: &str) -> Option<String> {
    let controllers = window.observe_controllers();
    (0..controllers.n_items())
        .filter_map(|position| {
            controllers
                .item(position)
                .and_downcast::<gtk::ShortcutController>()
        })
        .flat_map(|controller| {
            (0..controller.n_items())
                .filter_map(|position| controller.item(position).and_downcast::<gtk::Shortcut>())
                .collect::<Vec<_>>()
        })
        .find(|shortcut| {
            shortcut
                .trigger()
                .is_some_and(|trigger| trigger.to_str() == key)
        })
        .and_then(|shortcut| shortcut.action())
        .and_downcast::<gtk::NamedAction>()
        .map(|action| action.action_name().to_string())
}

fn every_act_is_reached_by_the_keys() {
    let rig = Rig::listed();
    rig.until_page("people");
    // Escape goes back, as the back button does.
    assert_eq!(
        shortcut(&rig.window, BACK_KEY),
        Some(format!("{GROUP}.back"))
    );
    // Each person is a row Enter chooses; "Not listed?" and the top bar's
    // menus take the focus.
    let list = rig.window.people_list();
    let mut index = 0;
    while let Some(row) = list.row_at_index(index) {
        assert!(row.is_activatable() && row.is_focusable(), "row {index}");
        index += 1;
    }
    assert_eq!(index, 2);
    assert!(rig.window.not_listed_button().is_focusable());
    let buttons: Vec<gtk::MenuButton> = crate::descendants(rig.window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::MenuButton>().ok())
        .collect();
    assert_eq!(buttons.len(), 2, "the accessibility and power menus");
    for button in &buttons {
        assert!(reachable(button.upcast_ref()));
        assert!(button.menu_model().is_some());
    }
    // The prompt's controls: the entries Enter answers, the back button.
    let prompt = rig.window.prompt();
    assert!(reachable(prompt.back_button().upcast_ref()));
    assert!(reachable(prompt.password_entry().upcast_ref()));
    assert!(reachable(prompt.visible_entry().upcast_ref()));
}

/// Whether `widget`, or a part of it, takes the keyboard's focus.
fn reachable(widget: &gtk::Widget) -> bool {
    widget.can_focus()
        && crate::descendants(widget)
            .iter()
            .any(WidgetExt::is_focusable)
}

fn a_window_without_a_greeter_does_nothing() {
    // The window and its prompt tell nobody until a greeter is connected.
    let window = showing(&Screen {
        page: Page::People,
        people_open: true,
        person: None,
        entry: None,
        line: None,
        busy: false,
        back: false,
    });
    assert_eq!(format!("{:?}", window::Handlers::default()), "Handlers");
    // A prompt made on its own shows nothing yet.
    let alone = atomos_login_client::prompt::Prompt::default();
    assert_eq!(alone.message_label().label(), "");
    assert_eq!(
        format!("{:?}", atomos_login_client::prompt::Handlers::default()),
        "Handlers"
    );
    window
        .people_list()
        .row_at_index(0)
        .unwrap_or_else(|| panic!("a row"))
        .emit_activate();
    window.not_listed_button().emit_clicked();
    window.show(&alice_with(Line {
        warning: false,
        text: Shown::Said("Welcome".to_owned()),
    }));
    window.prompt().back_button().emit_clicked();
    drained();
    assert_eq!(window.page().as_deref(), Some("prompt"));
    assert!(
        !window
            .prompt()
            .message_label()
            .has_css_class("login-dialog-message-warning")
    );
    window.destroy();
}
