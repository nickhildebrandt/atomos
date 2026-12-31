// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider as the shell asks it (decision 0262): over the
//! private bus, from a connection of the test's own, each method of
//! `de.ts13.atomos.DesktopShell.SearchProvider1` -- the places a query asks the time
//! of, their names and their times there on a fixed clock, and the
//! place's clock or the world clocks they open.

use std::path::Path;

use adw::prelude::*;
use atomos_clocks::application;
use atomos_clocks::messages::DOMAIN;
use atomos_clocks::search_provider::{self, OBJECT, Times};
use atomos_clocks::window::Window;
use atomos_clocks_model::clock_face;
use atomos_clocks_model::locale::Words;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::search::{Service, Shell};
use atomos_desktop_testkit::{translations, warnings};
use atomos_shell_interface::items;
use atomos_shell_model::provided::Meta;
use jiff::civil::time;

use crate::{clock, fresh_settings, part, registered, said, test, until, window_with};

/// The Clocks' name on the bus.
const NAME: &str = "de.ts13.atomos.Clocks";

/// Berlin's identifier.
const BERLIN: &str = "DE/Berlin/Berlin";

/// Honolulu's, a day behind Berlin in the morning.
const HONOLULU: &str = "US/Hawaii/Honolulu";

/// The tests of the Clocks' search.
pub(crate) fn search_tests() -> Vec<Test> {
    vec![
        test(
            "the_provider_finds_a_place_by_its_name_in_words_or_by_its_zone",
            results,
        ),
        test(
            "the_provider_describes_a_place_by_its_time_day_and_offset",
            metas,
        ),
        test(
            "the_provider_opens_a_place_s_clock_and_the_world_clocks",
            activated,
        ),
        test(
            "the_provider_sets_aside_the_person_s_language_s_asking_words",
            asked_in_the_person_s_language,
        ),
        test(
            "the_provider_is_served_once_at_the_application_s_path",
            served_once,
        ),
        test(
            "started_for_a_search_it_draws_no_window_and_ends_after_its_idle_time",
            started_for_a_search,
        ),
    ]
}

/// The shell's connection.
fn shell() -> Shell {
    Shell::connected().unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Verifies: R21.6. Technique: partition (a name, a name asked in words,
/// a zone written out, the asking words alone, a narrower query).
/// Oracle: specification (libgweather's table; the tz database's names;
/// `SearchProvider2`'s `GetSubsearchResultSet`).
fn results() {
    registered();
    let shell = shell();
    let found = |terms: &[&str]| {
        shell
            .results(NAME, OBJECT, terms)
            .unwrap_or_else(|error| panic!("{terms:?}: {}", said(&error)))
    };
    let berlin = found(&["berlin"]);
    assert_eq!(berlin.first().map(String::as_str), Some(BERLIN));
    assert_eq!(found(&["time", "in", "berlin"]), berlin);
    assert_eq!(found(&["Europe/Berlin"]), [BERLIN]);
    assert_eq!(found(&["time"]), Vec::<String>::new());
    let wider = found(&["ber"]);
    let narrower = shell
        .narrowed(NAME, OBJECT, &wider, &["berl"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(narrower.contains(&BERLIN.to_owned()));
    assert!(narrower.iter().all(|place| wider.contains(place)));
}

/// Verifies: R21.6. Technique: partition (a place on the same day, one a
/// day behind, an identifier of no place). Oracle: specification (the
/// tz database: at 08:41 UTC on 5 March 2024 it is 09:41 in Berlin and
/// 22:41 on the day before in Honolulu, eleven hours behind).
fn metas() {
    let own = shell();
    let application = registered();
    let registration =
        search_provider::register(own.connection(), OBJECT, &application, Times::of(clock()))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    let destination = own
        .connection()
        .unique_name()
        .unwrap_or_else(|| panic!("a connection to the bus has a name"));
    let asked = shell()
        .metas(
            &destination,
            OBJECT,
            &[BERLIN.to_owned(), HONOLULU.to_owned(), "nowhere".to_owned()],
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let metas = items::metas(&asked).unwrap_or_else(|error| panic!("{}", said(&error)));
    let format = clock().format();
    let written = |hour, minute| {
        clock_face::written(time(hour, minute, 0, 0), format, false, &Words::english())
    };
    assert_eq!(
        metas,
        [
            Meta {
                id: BERLIN.to_owned(),
                name: "Berlin, Berlin".to_owned(),
                description: Some(format!("{} \u{2022} Current timezone", written(9, 41))),
                icon: Some("globe-symbolic".to_owned()),
            },
            Meta {
                id: HONOLULU.to_owned(),
                name: "Honolulu, Hawaii".to_owned(),
                description: Some(format!(
                    "{} \u{2022} Yesterday \u{2022} 11 hours behind",
                    written(22, 41)
                )),
                icon: Some("globe-symbolic".to_owned()),
            },
            Meta {
                id: "nowhere".to_owned(),
                name: "nowhere".to_owned(),
                description: None,
                icon: None,
            },
        ]
    );
    assert!(own.connection().unregister_object(registration).is_ok());
}

/// Verifies: R21.6, R22.88. Technique: state transition (a place not
/// kept is added and shown, a kept one shown again, the search launched --
/// with the person's token, which the window takes as its startup ID; the
/// results opened with none, which sets none).
/// Oracle: specification (`SearchProvider2`'s `ActivateResult` and
/// `LaunchSearch`; upstream's `app.add-location`; decision 0262 point 5).
fn activated() {
    let window: Window = window_with(&clock(), &fresh_settings());
    window.set_page("alarm");
    let handed = atomos_desktop_kit::presenting::taken_by(&window);
    let shell = shell();
    shell
        .asked(
            NAME,
            OBJECT,
            "ActivateResult",
            &(HONOLULU, vec!["honolulu"], "").to_variant(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let world = window.world();
    until("the place's clock is added", || {
        world.item(HONOLULU).is_some()
    });
    assert_eq!(window.panel().word(), "world");
    let added = world.clocks().len();
    // What was said so far is the other steps'.
    let _ = warnings::taken();
    shell
        .asked(
            NAME,
            OBJECT,
            "ActivateResult",
            &(HONOLULU, vec!["honolulu"], "").to_variant(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(world.clocks().len(), added);
    // Its page shown again, not pushed a second time, which libadwaita
    // refuses with a critical.
    let navigation: adw::NavigationView = part(&window, "navigation_view");
    assert_eq!(navigation.navigation_stack().n_items(), 2);
    assert_eq!(warnings::taken(), Vec::<String>::new());
    window.set_page("timer");
    assert_eq!(
        *handed.borrow(),
        Vec::<String>::new(),
        "a startup ID set where no token was handed"
    );
    shell
        .asked(
            NAME,
            OBJECT,
            "LaunchSearch",
            &(vec!["time"], "the-person-s-act").to_variant(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(window.panel().word(), "world");
    assert_eq!(
        *handed.borrow(),
        ["the-person-s-act"],
        "the person's token is not the window's"
    );
    window.destroy();
}

/// Verifies: R21.6, R9.4. Technique: partition (a place asked with the
/// person's language's keyword and joining word, those words alone).
/// Oracle: specification (the French catalogue: the keyword "heure" and
/// the joining word, an a with a grave accent; "heure a Paris", so
/// accented, asks what "Paris" asks).
fn asked_in_the_person_s_language() {
    /// French's joining word, as `po/fr.po` gives it.
    const JOINING: &str = "\u{e0}";
    registered();
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/fr.po"),
        DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::PROGRAM.translate_from(compiled.path());
    let shell = shell();
    let found = |terms: &[&str]| shell.results(NAME, OBJECT, terms);
    let (asking, paris, asked, words) = (
        search_provider::asking(),
        found(&["paris"]),
        found(&["heure", JOINING, "paris"]),
        found(&["heure", JOINING]),
    );
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    let said_of = |found: Result<Vec<String>, glib::Error>| {
        found.unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    assert!(asking.says(JOINING) && asking.says("heure") && asking.says("in"));
    let paris = said_of(paris);
    assert_ne!(paris, Vec::<String>::new());
    assert_eq!(said_of(asked), paris);
    assert_eq!(said_of(words), Vec::<String>::new());
}

/// Verifies: R21.6. Technique: partition (a second registration, an
/// application on no bus). Oracle: specification (decision 0262 point 1:
/// the application's path; the entry's `Implements=`).
fn served_once() {
    assert_eq!(format!("{:?}", Times::of(clock())), "Times");
    let application = registered();
    let connection = application
        .dbus_connection()
        .unwrap_or_else(|| panic!("the application is on no bus"));
    assert!(
        search_provider::register(&connection, OBJECT, &application, Times::of(clock())).is_err()
    );
    assert_eq!(OBJECT, atomos_activation::object_path(NAME));
    let entry = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/data/de.ts13.atomos.Clocks.desktop.in"
    ))
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        entry.lines().any(|line| line
            == "Implements=de.ts13.atomos.DesktopShell.SearchProvider1;de.ts13.atomos.DesktopShell.LiveItems1;de.ts13.atomos.DesktopShell.DateMenu1;"),
        "the entry declares the provider"
    );
    let alone = adw::Application::new(None::<&str>, gio::ApplicationFlags::NON_UNIQUE);
    assert!(search_provider::registered(None, OBJECT, &alone, Times::of(clock())).is_none());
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
/// it answers each -- the place's zone written out, shows no window, and ends by itself, its idle time
/// after the last call, with exit code 0 -- the second call answered
/// because the first did not end it; started again, a result activated, it
/// shows one window. Started as its unit starts it before the session
/// starts no app, without the option, it shows a window for the search
/// alone: the breaker.
fn started_for_a_search() {
    let started = || {
        Service::started(Path::new(env!("CARGO_BIN_EXE_atomos-clocks")), NAME, |_| {})
            .unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let windows = |service: &Service| service.windows().map_err(|error| said(&error));
    let service = started();
    let shell = service.shell();
    let found = shell
        .results(NAME, OBJECT, &["Europe/Berlin"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(found, [BERLIN]);
    assert_eq!(windows(&service), Ok(Vec::new()));
    let narrowed = shell
        .narrowed(NAME, OBJECT, &found, &["Europe/Berlin"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(narrowed, [BERLIN]);
    // Its description read on the system's clock, which the first one
    // makes.
    let described = shell
        .metas(NAME, OBJECT, &narrowed)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let metas = items::metas(&described).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        metas
            .iter()
            .map(|meta| meta.id.as_str())
            .collect::<Vec<_>>(),
        [BERLIN]
    );
    assert_eq!(windows(&service), Ok(Vec::new()));
    let ended = service
        .ended_within(search_provider::IDLE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(ended.exit, Some(0), "{}", ended.said);
    let service = started();
    service
        .shell()
        .asked(
            NAME,
            OBJECT,
            "ActivateResult",
            &(BERLIN, vec!["Europe/Berlin"], "").to_variant(),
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
