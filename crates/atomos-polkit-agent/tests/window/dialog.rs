// SPDX-License-Identifier: GPL-3.0-or-later

//! The dialog on its own -- its picture, its accessibility tree, a
//! language -- and the interface's reading of polkitd's calls.

use std::collections::HashMap;
use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::translation::bind_or_warn;
use atomos_desktop_kit::{clipboard, program};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{pseudolocale, translations};
use atomos_polkit_agent::dialog::Dialog;
use atomos_polkit_agent::interface::{self, Begin, Call};
use atomos_polkit_agent::messages::{self, DOMAIN};
use atomos_polkit_agent_model::accounts::Identity;
use atomos_polkit_agent_model::conversation::{Conversation, Effect, Event};
use atomos_polkit_agent_model::helper::Said;

use crate::{accessible, drained, pictured};

pub(crate) fn dialog_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_dialog_asks_for_a_password",
            the_dialog_asks_for_a_password,
        ),
        Test::new(
            "an_echoed_prompt_shows_what_is_typed",
            an_echoed_prompt_shows_what_is_typed,
        ),
        Test::new(
            "a_password_shown_and_copied_is_copied_as_a_secret",
            a_password_shown_and_copied_is_copied_as_a_secret,
        ),
        Test::new("the_dialog_in_german", the_dialog_in_german),
        Test::new(
            "the_dialog_keeps_r9_7_in_both_pseudo_locales",
            the_dialog_keeps_r9_7_in_both_pseudo_locales,
        ),
        Test::new(
            "the_interface_reads_polkitd_s_calls",
            the_interface_reads_polkitd_s_calls,
        ),
        Test::new(
            "the_interface_refuses_what_polkitd_does_not_call",
            the_interface_refuses_what_polkitd_does_not_call,
        ),
        Test::new(
            "a_binding_refused_leaves_the_messages_english",
            a_binding_refused_leaves_the_messages_english,
        ),
    ]
}

/// The person's identity.
fn ada() -> Identity {
    Identity {
        uid: 1000,
        account: "ada".to_owned(),
        name: "Ada Lovelace".to_owned(),
    }
}

/// A dialog shown, asking for a password.
fn asking() -> Dialog {
    let dialog = Dialog::new(
        "Authentication is required to mount Backup (/dev/sdb1)",
        &[ada()],
        0,
    );
    dialog.show();
    dialog.show_prompt("Password", false);
    drained();
    dialog
}

fn the_dialog_asks_for_a_password() {
    let dialog = asking();
    assert_eq!(dialog.title(), "Authentication Required");
    assert!(dialog.entry().is_visible());
    assert!(dialog.entry().shows_peek_icon());
    pictured(&dialog, "asking", "window");
    accessible(&dialog, "asking", "tree");
    dialog.finish();
}

fn an_echoed_prompt_shows_what_is_typed() {
    let dialog = asking();
    dialog.show_prompt("One-time code", true);
    dialog.entry().set_text("123456");
    let typed = dialog
        .entry()
        .delegate()
        .and_downcast::<gtk::Text>()
        .unwrap_or_else(|| panic!("the entry types into a text"));
    assert!(typed.is_visible(), "what is typed is shown");
    assert!(dialog.entry().shows_peek_icon(), "the person may hide it");
    dialog.show_prompt("Password", false);
    assert!(!typed.is_visible(), "a password is hidden again");
    dialog.show_info("Look at your phone");
    assert!(dialog.info_label().is_visible());
    assert_eq!(dialog.entry().text(), "", "a message empties the entry");
    dialog.finish();
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// Hidden, a copy of the password leaves the clipboard as it was; shown,
/// it is copied as a secret, which the clipboard's history never keeps.
/// The hidden half holds GTK's own refusal, which the kit's guard
/// repeats; only the shown half, copied marked, shows the guard at work.
fn a_password_shown_and_copied_is_copied_as_a_secret() {
    let dialog = asking();
    let entry = dialog.entry();
    entry.set_text("hunter2");
    let typed = entry
        .delegate()
        .and_downcast::<gtk::Text>()
        .unwrap_or_else(|| panic!("the entry types into a text"));
    let held = || {
        let board = entry.clipboard();
        let text = glib::MainContext::default()
            .block_on(board.read_text_future())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (
            text.map(String::from),
            clipboard::is_secret(&board.formats()),
        )
    };
    entry.clipboard().set_text("before");
    drained();
    typed.select_region(0, -1);
    typed.emit_by_name::<()>("copy-clipboard", &[]);
    drained();
    assert_eq!(held(), (Some("before".to_owned()), false));
    typed
        .activate_action("misc.toggle-visibility", None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    typed.select_region(0, -1);
    typed.emit_by_name::<()>("copy-clipboard", &[]);
    drained();
    assert_eq!(held(), (Some("hunter2".to_owned()), true));
    dialog.finish();
}

/// Verifies: R9.8. Technique: partition. Oracle: specification (the
/// rulebook's R9.8: nothing cut, the template's messages marked, the
/// layout mirrored).
fn the_dialog_keeps_r9_7_in_both_pseudo_locales() {
    let made = || {
        let dialog = Dialog::new(
            "Authentication is required to mount Backup (/dev/sdb1)",
            &[ada()],
            0,
        );
        dialog.show();
        // PAM's prompt as the agent shows it: its "Password:" the
        // translated "Password", as the conversation hands it on.
        let asked = Conversation::new().on(Event::Said(Said::Prompt {
            text: "Password:".to_owned(),
            echo: false,
        }));
        let [Effect::Prompt { hint, .. }] = asked.as_slice() else {
            panic!("PAM's prompt is asked as no prompt: {asked:?}");
        };
        dialog.show_prompt(&messages::line(hint), false);
        drained();
        dialog
            .root()
            .and_downcast::<gtk::Window>()
            .unwrap_or_else(|| panic!("the dialog is shown in no window"))
    };
    let found = pseudolocale::violations(DOMAIN, Path::new(env!("CARGO_MANIFEST_DIR")), &made);
    // GTK's own password entry keeps its text and its icons where they are
    // from left to right, in either direction; no code of the agent sets
    // a direction. A departure of GTK's, said and kept in sight.
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("in ar-XB, GtkPasswordEntry entry does not mirror GtkText at 0,0 "),
        "{found:?}"
    );
}

fn the_dialog_in_german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    bind_or_warn(DOMAIN, compiled.path());
    let root = Identity {
        uid: 0,
        account: "root".to_owned(),
        name: "root".to_owned(),
    };
    let dialog = Dialog::new(
        "Zum Einh\u{e4}ngen von Backup (/dev/sdb1) ist eine Legitimierung erforderlich",
        &[root, ada()],
        0,
    );
    dialog.show();
    dialog.show_prompt("Passwort", false);
    dialog.show_error("Das hat leider nicht funktioniert. Bitte versuchen Sie es erneut.");
    drained();
    let title = dialog.title();
    let cancel = dialog.cancel_button().label();
    pictured(&dialog, "german", "window");
    accessible(&dialog, "german", "tree");
    dialog.finish();
    bind_or_warn(DOMAIN, Path::new(program::LOCALE_DIRECTORY));
    assert_ne!(title, "Authentication Required");
    assert_ne!(cancel.as_deref(), Some("Cancel"));
}

fn the_interface_reads_polkitd_s_calls() {
    let info = interface::info().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for method in ["BeginAuthentication", "CancelAuthentication"] {
        assert!(info.lookup_method(method).is_some(), "{method}");
    }
    let begin = crate::fakes::begin_arguments(
        "c",
        Some(7),
        &[
            crate::fakes::Identity::User(1000),
            crate::fakes::Identity::Group(27),
        ],
    );
    let parsed = Call::parse_call(
        interface::PATH,
        Some(interface::INTERFACE),
        "BeginAuthentication",
        begin,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        parsed,
        Call::Begin(Begin {
            action: "org.freedesktop.udisks2.filesystem-mount".to_owned(),
            message: "Authentication is required to mount Backup (/dev/sdb1)".to_owned(),
            icon: "drive-removable-media".to_owned(),
            details: vec![
                ("polkit.caller-pid".to_owned(), "1".to_owned()),
                ("polkit.subject-pid".to_owned(), "7".to_owned()),
            ],
            cookie: "c".to_owned(),
            identities: vec![Some(1000), None],
        })
    );
    // A user written without its ID, or with one of another type, is none.
    let mut without: HashMap<String, glib::Variant> = HashMap::new();
    without.insert("name".to_owned(), "ada".to_variant());
    let mut mistyped: HashMap<String, glib::Variant> = HashMap::new();
    mistyped.insert("uid".to_owned(), "1000".to_variant());
    let odd = (
        "a",
        "m",
        "i",
        HashMap::<String, String>::new(),
        "c",
        vec![
            ("unix-user".to_owned(), without),
            ("unix-user".to_owned(), mistyped),
        ],
    )
        .to_variant();
    let parsed = Call::parse_call(interface::PATH, None, "BeginAuthentication", odd)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        matches!(parsed, Call::Begin(Begin { ref identities, .. }) if identities == &[None, None])
    );
    assert_eq!(
        Call::parse_call(
            interface::PATH,
            Some(interface::INTERFACE),
            "CancelAuthentication",
            ("c",).to_variant()
        )
        .ok(),
        Some(Call::Cancel("c".to_owned()))
    );
}

fn the_interface_refuses_what_polkitd_does_not_call() {
    for (xml, what) in [
        ("<node/>", "an introspection without the interface"),
        ("<node", "an introspection that does not read"),
    ] {
        assert!(interface::info_from(xml).is_err(), "{what}");
    }
    for (interface_name, method, arguments, refusal) in [
        (
            Some("org.example.Other"),
            "CancelAuthentication",
            ("c",).to_variant(),
            gio::DBusError::UnknownInterface,
        ),
        (
            Some(interface::INTERFACE),
            "Authenticate",
            ("c",).to_variant(),
            gio::DBusError::UnknownMethod,
        ),
        (
            Some(interface::INTERFACE),
            "BeginAuthentication",
            ("c",).to_variant(),
            gio::DBusError::InvalidArgs,
        ),
        (
            Some(interface::INTERFACE),
            "CancelAuthentication",
            (1_u32,).to_variant(),
            gio::DBusError::InvalidArgs,
        ),
    ] {
        let error = Call::parse_call(interface::PATH, interface_name, method, arguments)
            .err()
            .unwrap_or_else(|| panic!("{method} is refused"));
        assert_eq!(error.kind::<gio::DBusError>(), Some(refusal), "{method}");
    }
    let registration = interface::registration("7", "C")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(registration.type_().as_str(), "((sa{sv})so)");
    let unregistration = interface::unregistration("7")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(unregistration.type_().as_str(), "((sa{sv})o)");
}

fn a_binding_refused_leaves_the_messages_english() {
    bind_or_warn(DOMAIN, Path::new("/nonexistent/a\0b"));
    let dialog = Dialog::new("m", &[ada()], 0);
    assert_eq!(dialog.title(), "Authentication Required");
    bind_or_warn(DOMAIN, Path::new(program::LOCALE_DIRECTORY));
}
