// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider as the shell asks it (decision 0262): over the
//! private bus, from a connection of the test's own, each method of
//! `de.ts13.atomos.DesktopShell.SearchProvider1` -- the pages a search finds, by the
//! window's own search over the one table of pages, their names,
//! descriptions and icons, and the page or the search they open.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::search::{Service, Shell};
use atomos_shell_interface::items;
use atomos_shell_model::provided::Meta;
use atomos_system_settings::search_provider::{self, OBJECT};
use atomos_system_settings::settings::SCHEMA;
use atomos_system_settings_model::panel::Panel;

use super::{nowhere, part, registered, said, scratch, until, window_on};

/// The tests of this module.
pub(crate) fn provider_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_provider_finds_the_pages_the_window_s_search_finds",
            results,
        ),
        Test::new(
            "the_provider_describes_a_page_by_its_name_description_and_icon",
            metas,
        ),
        Test::new(
            "the_provider_opens_a_page_and_a_search",
            opened_by_the_search,
        ),
        Test::new(
            "the_provider_is_served_once_at_the_application_s_path",
            served_once,
        ),
        Test::new(
            "started_for_a_search_it_draws_no_window_and_ends_after_its_idle_time",
            started_for_a_search,
        ),
    ]
}

/// The shell's connection.
fn shell() -> Shell {
    Shell::connected().unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Verifies: R21.6. Technique: partition (a name, a keyword's start shared
/// by three pages, two terms, nothing, a narrower query). Oracle:
/// specification (upstream's `cc-search-provider.c` over the panels'
/// entries; `SearchProvider2`'s `GetSubsearchResultSet`).
fn results() {
    registered();
    let shell = shell();
    let found = |terms: &[&str]| {
        shell
            .results(SCHEMA.word(), OBJECT, terms)
            .unwrap_or_else(|error| panic!("{terms:?}: {}", said(&error)))
    };
    assert_eq!(found(&["sound"]), ["sound"]);
    assert_eq!(found(&["blue"]), ["network", "bluetooth", "sound"]);
    assert_eq!(found(&["time", "zone"]), ["datetime"]);
    assert_eq!(found(&["wellbeing"]), Vec::<String>::new());
    let wider = found(&["blu"]);
    assert_eq!(
        shell
            .narrowed(SCHEMA.word(), OBJECT, &wider, &["bluet"])
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        ["network", "bluetooth", "sound"]
    );
    assert_eq!(
        shell
            .narrowed(SCHEMA.word(), OBJECT, &wider, &["bluetooth", "obex"])
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        ["bluetooth"]
    );
}

/// Verifies: R21.6. Technique: partition (a page, a word that names
/// none). Oracle: specification (the panels' entries: `Name`, `Comment`,
/// `Icon`; the shell's reader of a description).
fn metas() {
    registered();
    let asked = shell()
        .metas(
            SCHEMA.word(),
            OBJECT,
            &["datetime".to_owned(), "nothing".to_owned()],
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let metas = items::metas(&asked).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        metas,
        [
            Meta {
                id: "datetime".to_owned(),
                name: "Date & Time".to_owned(),
                description: Some("Time zone and clock settings".to_owned()),
                icon: Some(Panel::DateTime.icon().to_owned()),
            },
            Meta {
                id: "nothing".to_owned(),
                name: "nothing".to_owned(),
                description: None,
                icon: None,
            },
        ]
    );
}

/// Verifies: R21.6, R22.88. Technique: state transition (a result
/// activated with no token, which sets no startup ID; a result that names
/// no page, whose token no window takes and none keeps; a search launched
/// with the person's token, which the window takes as its startup ID).
/// Oracle: specification (`SearchProvider2`'s `ActivateResult` and
/// `LaunchSearch`; decision 0262 point 5: the application's own actions).
fn opened_by_the_search() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    window.show_panel(Panel::Sound);
    let handed = atomos_desktop_kit::presenting::taken_by(&window);
    let shell = shell();
    shell
        .asked(
            SCHEMA.word(),
            OBJECT,
            "ActivateResult",
            &("datetime", vec!["time"], "").to_variant(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the page is shown", || {
        window.shown() == Some(Panel::DateTime)
    });
    shell
        .asked(
            SCHEMA.word(),
            OBJECT,
            "ActivateResult",
            &("nothing", vec!["no"], "taken-by-none").to_variant(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(window.shown(), Some(Panel::DateTime));
    assert_eq!(search_provider::panel_of("nothing"), None);
    assert_eq!(
        *handed.borrow(),
        Vec::<String>::new(),
        "a startup ID set where no window was shown for it"
    );
    shell
        .asked(
            SCHEMA.word(),
            OBJECT,
            "LaunchSearch",
            &(vec!["time", "zone"], "the-person-s-act").to_variant(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let entry: gtk::SearchEntry = part(&window, "search_entry");
    until("the search is opened with the terms", || {
        entry.text() == "time zone"
    });
    assert_eq!(
        *handed.borrow(),
        ["the-person-s-act"],
        "the person's token is not the window's"
    );
    window.destroy();
}

/// Verifies: R21.6. Technique: partition (a second registration, an
/// application on no bus). Oracle: specification (decision 0262 point 1:
/// the application's path; the entry's `Implements=`).
fn served_once() {
    let application = registered();
    let connection = application
        .dbus_connection()
        .unwrap_or_else(|| panic!("the application is on no bus"));
    assert!(search_provider::register(&connection, &application).is_err());
    assert_eq!(OBJECT, atomos_activation::object_path(SCHEMA.word()));
    let entry = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/data/de.ts13.atomos.SystemSettings.desktop.in"
    ))
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        entry
            .lines()
            .any(|line| line == "Implements=de.ts13.atomos.DesktopShell.SearchProvider1;"),
        "the entry declares the provider"
    );
    let alone = adw::Application::new(None::<&str>, gio::ApplicationFlags::NON_UNIQUE);
    assert!(search_provider::registered(None, &alone).is_none());
}

/// Verifies: R21.6, R22.52. Technique: state transition (nothing running;
/// the program started for a search; its calls; its idle time; started
/// again and a result activated). Oracle: observation (the windows GTK
/// exports on the bus, the program's end and exit code) and specification
/// (decision 0262 point 6: nothing is started for nothing; decision 0239,
/// amended 2026-12-26: a search draws no window, and the app ends its idle
/// time after the last call).
///
/// The program started as the bus starts it once the session starts no
/// app -- its unit's `--gapplication-service` -- on a bus of its own, so
/// that nothing of the app runs before: asked twice as the shell asks,
/// it answers each -- the page it names, shows no window, and ends by itself, its idle time
/// after the last call, with exit code 0 -- the second call answered
/// because the first did not end it; started again, a result activated, it
/// shows one window. Started as its unit starts it before the session
/// starts no app, without the option, it shows a window for the search
/// alone: the breaker.
fn started_for_a_search() {
    let started = || {
        Service::started(
            Path::new(env!("CARGO_BIN_EXE_atomos-system-settings")),
            SCHEMA.word(),
            |_| {},
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let windows = |service: &Service| service.windows().map_err(|error| said(&error));
    let service = started();
    let shell = service.shell();
    let found = shell
        .results(SCHEMA.word(), OBJECT, &["sound"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(found, ["sound"]);
    assert_eq!(windows(&service), Ok(Vec::new()));
    let narrowed = shell
        .narrowed(SCHEMA.word(), OBJECT, &found, &["sound"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(narrowed, ["sound"]);
    assert_eq!(windows(&service), Ok(Vec::new()));
    let ended = service
        .ended_within(search_provider::IDLE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(ended.exit, Some(0), "{}", ended.said);
    let service = started();
    service
        .shell()
        .asked(
            SCHEMA.word(),
            OBJECT,
            "ActivateResult",
            &("sound", vec!["sound"], "").to_variant(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        service.shown().map_err(|error| said(&error)),
        Ok(vec!["1".to_owned()])
    );
    let ended = service
        .quit()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(ended.exit, Some(0), "{}", ended.said);
}
