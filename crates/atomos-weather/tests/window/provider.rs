// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider as the shell asks it: over the private bus, from a
//! connection of the test's own, each method of
//! `org.gnome.Shell.SearchProvider2` -- the results of the places kept,
//! their names and their forecasts as the service holds them, asked with
//! `Held` and never `Forecast`, and the place or the search they open.

use std::collections::HashMap;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait;
use atomos_weather::forecasts::Method;
use atomos_weather::search_provider::{
    self, Activate, Call, INTERFACE, INTROSPECTION, Initial, Launch, Metas, OBJECT, Places,
    Subsearch, UNREAD,
};
use atomos_weather::settings::SCHEMA;
use atomos_weather::window::{Location, Shown, Window};
use gio::prelude::DBusMethodCall;
use serde_json::json;

use crate::service::{Answer, fake};
use crate::{OSLO, drained, in_oslo, registered, said, test, until_undrained};

/// The tests of the search provider.
pub(crate) fn provider_tests() -> Vec<Test> {
    vec![
        test("the_provider_finds_the_places_kept", results),
        test("the_provider_describes_from_what_is_held", metas),
        test("the_provider_opens_a_place_and_a_search", activated),
        test("every_method_is_read_to_its_arguments", calls),
        test("the_provider_is_served_once", served_once),
        test(
            "the_provider_is_served_at_the_application_s_path",
            at_the_application_s_path,
        ),
        test("unreadable_places_answer_failed", unreadable),
        test(
            "the_provider_answers_from_the_settings_it_is_handed",
            handed,
        ),
    ]
}

/// A connection of the test's own to the private bus.
pub(crate) fn shell() -> gio::DBusConnection {
    let address = gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    gio::DBusConnection::for_address_sync(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The provider's answer to `method` with `parameters`, asked from
/// `shell` while the main context runs the application's side.
fn asked(shell: &gio::DBusConnection, method: &str, parameters: &glib::Variant) -> glib::Variant {
    called(shell, SCHEMA, method, parameters)
        .unwrap_or_else(|error| panic!("{method}: {}", said(&error)))
}

/// The answer, or the error, of the provider served by the connection
/// `destination` names to `method` with `parameters`, asked from `shell`
/// while the main context runs the serving side.
fn called(
    shell: &gio::DBusConnection,
    destination: &str,
    method: &str,
    parameters: &glib::Variant,
) -> Result<glib::Variant, glib::Error> {
    let answer = std::rc::Rc::new(std::cell::RefCell::new(None));
    let kept = answer.clone();
    shell.call(
        Some(destination),
        OBJECT,
        INTERFACE,
        method,
        Some(parameters),
        None,
        gio::DBusCallFlags::NONE,
        5000,
        gio::Cancellable::NONE,
        move |result| {
            kept.replace(Some(result));
        },
    );
    until_undrained(&format!("the answer to {method}"), || {
        answer.borrow().is_some()
    });
    answer.take().unwrap_or_else(|| panic!("no answer"))
}

/// The strings of an answer of `(as)`.
fn strings(answer: &glib::Variant) -> Vec<String> {
    answer.get::<(Vec<String>,)>().map_or_else(
        || panic!("not (as): {}", answer.type_()),
        |(strings,)| strings,
    )
}

/// Runs the main context in windows of a fifth of a second until one
/// passes in which the forecast service was asked nothing new -- the date
/// menu's own asking (`Held`), which a change of the places or of the
/// current location sets off, done: the date menu says no end of it
/// (M0.394, carried by M0.514's addendum) -- and then forgets what it was asked, so that what follows is
/// the search's alone.
fn quiet() {
    wait::until_quiet(
        "the date menu's asking done",
        std::time::Duration::from_millis(200),
        || fake().seen().len(),
    );
    fake().answer(Answer::CURRENT, Answer::CURRENT);
}

/// The provider's results: a place kept by its name, its state or its
/// country, a keyword alone, the narrower search; nothing fetched.
fn results() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = in_oslo("hourly");
    settings
        .set_strv(atomos_weather::settings::keys::PLACES, [OSLO, "NO/Bergen"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    registered();
    let shell = shell();
    quiet();
    let initial = |terms: &[&str]| {
        strings(&asked(
            &shell,
            "GetInitialResultSet",
            &(terms.to_vec(),).to_variant(),
        ))
    };
    assert_eq!(initial(&["oslo"]), vec![format!("place:{OSLO}")]);
    assert_eq!(initial(&["norway"]).len(), 2);
    assert_eq!(initial(&["weather"]), vec![format!("place:{OSLO}")]);
    assert_eq!(initial(&["atlantis"]), Vec::<String>::new());
    let previous = vec![format!("place:{OSLO}"), "place:NO/Bergen".to_owned()];
    let narrower = strings(&asked(
        &shell,
        "GetSubsearchResultSet",
        &(previous, vec!["berg"]).to_variant(),
    ));
    assert_eq!(narrower, vec!["place:NO/Bergen".to_owned()]);
    let _ = shell.close_sync(gio::Cancellable::NONE);
    assert!(
        fake().seen().is_empty(),
        "a search asks the service nothing"
    );
}

/// The metas: one for each result asked, in its order -- GNOME Shell
/// refuses any other number -- each its name and the forecast held as its
/// description, asked with `Held` alone; a place without one held is
/// named without one, and a result that no longer resolves by its
/// identifier.
fn metas() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    in_oslo("hourly");
    registered();
    let shell = shell();
    quiet();
    let identifiers = vec![
        format!("place:{OSLO}"),
        "nothing".to_owned(),
        "place:XX/None".to_owned(),
    ];
    let answer = asked(
        &shell,
        "GetResultMetas",
        &(identifiers.clone(),).to_variant(),
    );
    let (metas,) = answer
        .get::<(Vec<HashMap<String, glib::Variant>>,)>()
        .unwrap_or_else(|| panic!("not (aa{{sv}}): {}", answer.type_()));
    assert_eq!(
        metas
            .iter()
            .map(|meta| (
                meta["id"].str().map(str::to_owned),
                meta["name"].str().map(str::to_owned)
            ))
            .collect::<Vec<_>>(),
        [
            (Some(format!("place:{OSLO}")), Some("Oslo".to_owned())),
            (Some("nothing".to_owned()), Some("nothing".to_owned())),
            (Some("place:XX/None".to_owned()), Some("XX/None".to_owned())),
        ]
    );
    assert!(!metas[1].contains_key("description"));
    let meta = &metas[0];
    assert_eq!(meta["id"].str(), Some(format!("place:{OSLO}").as_str()));
    assert_eq!(meta["name"].str(), Some("Oslo"));
    let description = meta["description"].str().unwrap_or_default().to_owned();
    assert!(description.contains("\u{b0}C"), "{description}");
    assert!(meta.contains_key("icon"));
    assert_eq!(fake().seen(), vec!["de.ts13.atomos.Forecasts.Held"]);
    // Nothing held: the name alone, and the Weather's own picture.
    fake().answer(Answer::CURRENT, Answer::Error("NotHeld", json!({})));
    let answer = asked(&shell, "GetResultMetas", &(identifiers,).to_variant());
    let (metas,) = answer
        .get::<(Vec<HashMap<String, glib::Variant>>,)>()
        .unwrap_or_else(|| panic!("not (aa{{sv}})"));
    assert!(!metas[0].contains_key("description"));
    assert_eq!(fake().seen(), vec!["de.ts13.atomos.Forecasts.Held"]);
    // A silent service is waited for until the deadline, which ends the
    // call by its cause (§5d rule 45, the third kind): the service never
    // answers, so nothing but the deadline ends it -- not before it, which
    // load only lengthens -- and the place is named without a forecast. (A
    // count of the calls would race the fake's thread, which nothing it
    // answers orders after the deadline.)
    fake().answer(Answer::CURRENT, Answer::Silent);
    let began = std::time::Instant::now();
    let answer = asked(
        &shell,
        "GetResultMetas",
        &(vec![format!("place:{OSLO}")],).to_variant(),
    );
    let waited = began.elapsed();
    assert!(
        waited >= Method::Held.deadline(),
        "the call ended after {waited:?}, before its deadline"
    );
    let (metas,) = answer
        .get::<(Vec<HashMap<String, glib::Variant>>,)>()
        .unwrap_or_else(|| panic!("not (aa{{sv}})"));
    assert_eq!(metas[0]["name"].str(), Some("Oslo"));
    assert!(
        !metas[0].contains_key("description"),
        "a place whose forecast never came is described"
    );
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let _ = shell.close_sync(gio::Cancellable::NONE);
}

/// `ActivateResult` shows the place in the window, `LaunchSearch` opens
/// the places search with the shell's terms; the current location is a
/// result while it is known.
fn activated() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = in_oslo("hourly");
    let application = registered();
    for window in application.windows() {
        window.destroy();
    }
    drained();
    // The window the shell's activation shows: the command line has opened
    // none in the tests' application.
    let _opened = crate::window_with(&settings);
    let shell = shell();
    let _ = asked(
        &shell,
        "ActivateResult",
        &("place:NO/Bergen", vec!["bergen"], 0_u32).to_variant(),
    );
    let window = application
        .windows()
        .into_iter()
        .find_map(|window| window.downcast::<Window>().ok())
        .unwrap_or_else(|| panic!("no window"));
    until_undrained("Bergen's forecast", || {
        window.shown() == Shown::Place("NO/Bergen".to_owned()) && !window.busy()
    });
    let _ = asked(
        &shell,
        "LaunchSearch",
        &(vec!["tromso"], 0_u32).to_variant(),
    );
    let popover = window.popover();
    until_undrained("the search", || popover.is_visible());
    assert_eq!(popover.entry().text(), "tromso");
    popover.popdown();
    // The current location, not known, is named but not described.
    let meta = |shell: &gio::DBusConnection| {
        let answer = asked(shell, "GetResultMetas", &(vec!["current"],).to_variant());
        let (metas,) = answer
            .get::<(Vec<HashMap<String, glib::Variant>>,)>()
            .unwrap_or_else(|| panic!("not (aa{{sv}})"));
        assert_eq!(metas.len(), 1);
        metas[0]["name"].str().map(str::to_owned)
    };
    quiet();
    assert_eq!(meta(&shell).as_deref(), Some("Current Location"));
    assert_eq!(fake().seen(), Vec::<String>::new());
    // The current location, known to the window, is a result, described
    // by the forecast held for the portal's position, not its city's.
    window.located(Ok(atomos_places::Coordinates {
        latitude: 59.95,
        longitude: 10.8,
    }));
    until_undrained("the current location's forecast", || !window.busy());
    assert!(matches!(window.location(), Location::Located(..)));
    quiet();
    assert_eq!(meta(&shell).as_deref(), Some("Oslo"));
    assert_eq!(fake().positions(), [(59.95, 10.8)]);
    settings
        .set_string(atomos_weather::settings::keys::SHOWN, "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let found = strings(&asked(
        &shell,
        "GetInitialResultSet",
        &(vec!["weather"],).to_variant(),
    ));
    assert_eq!(found, vec!["current".to_owned()]);
    let _ = asked(
        &shell,
        "ActivateResult",
        &("current", vec!["weather"], 0_u32).to_variant(),
    );
    until_undrained("the current location", || window.shown() == Shown::Current);
    application.activate_action("show-place", Some(&"rubbish".to_variant()));
    drained();
    assert_eq!(window.shown(), Shown::Current);
    window.destroy();
    let _ = shell.close_sync(gio::Cancellable::NONE);
}

/// Each method is read to its arguments; arguments of another type, and a
/// method the interface does not have, are errors of D-Bus's own.
fn calls() {
    let parse = |method: &str, parameters: glib::Variant| {
        <Call as DBusMethodCall>::parse_call(OBJECT, Some(INTERFACE), method, parameters)
    };
    let terms = vec!["oslo".to_owned()];
    assert_eq!(
        parse("GetInitialResultSet", (terms.clone(),).to_variant()).ok(),
        Some(Call::Initial(Initial {
            terms: terms.clone()
        }))
    );
    assert_eq!(
        parse(
            "GetSubsearchResultSet",
            (terms.clone(), terms.clone()).to_variant()
        )
        .ok(),
        Some(Call::Subsearch(Subsearch {
            previous: terms.clone(),
            terms: terms.clone()
        }))
    );
    assert_eq!(
        parse("GetResultMetas", (terms.clone(),).to_variant()).ok(),
        Some(Call::Metas(Metas {
            identifiers: terms.clone()
        }))
    );
    assert_eq!(
        parse(
            "ActivateResult",
            ("current", terms.clone(), 7_u32).to_variant()
        )
        .ok(),
        Some(Call::Activate(Activate {
            identifier: "current".to_owned(),
            terms: terms.clone(),
            timestamp: 7
        }))
    );
    assert_eq!(
        parse("LaunchSearch", (terms.clone(), 7_u32).to_variant()).ok(),
        Some(Call::Launch(Launch {
            terms,
            timestamp: 7
        }))
    );
    let wrong = parse("LaunchSearch", ("oslo",).to_variant()).err();
    assert!(
        wrong.is_some_and(|error| error.matches(gio::DBusError::InvalidArgs)),
        "arguments of another type"
    );
    let unknown = parse("Fetch", ().to_variant()).err();
    assert!(
        unknown.is_some_and(|error| error.matches(gio::DBusError::UnknownMethod)),
        "a method of no interface"
    );
    // The introspection declares each method the enumeration reads.
    let interface = search_provider::interface(INTROSPECTION)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let none = search_provider::interface("<node/>").err();
    assert!(
        none.is_some_and(|error| error.matches(gio::DBusError::UnknownInterface)),
        "an introspection without the interface"
    );
    for method in [
        "GetInitialResultSet",
        "GetSubsearchResultSet",
        "GetResultMetas",
        "ActivateResult",
        "LaunchSearch",
    ] {
        assert!(interface.lookup_method(method).is_some(), "{method}");
    }
}

/// The object is served once: a second registration is refused, and said;
/// an application without a connection serves none.
fn served_once() {
    let application = registered();
    let connection = application
        .dbus_connection()
        .unwrap_or_else(|| panic!("no bus"));
    let again = search_provider::register(
        &connection,
        &application,
        &crate::sources(),
        Places::of(&crate::launched()),
    );
    assert!(again.is_err(), "the object is served already");
    assert!(
        search_provider::registered(
            Some(&connection),
            &application,
            &crate::sources(),
            Places::of(&crate::launched())
        )
        .is_none(),
        "the object is served already"
    );
    assert!(
        search_provider::registered(
            None,
            &application,
            &crate::sources(),
            Places::of(&crate::launched())
        )
        .is_none(),
        "no bus, no provider"
    );
}

/// A provider whose table of places does not read answers a search with
/// D-Bus's `Failed`, saying so.
fn unreadable() {
    let application = registered();
    let shell = shell();
    let places = Places {
        settings: crate::launched(),
        table: || None,
    };
    // Served on a connection of its own: the application's serves the
    // provider of the program's places already.
    let own = self::shell();
    let registration = search_provider::register(&own, &application, &crate::sources(), places)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let destination = own
        .unique_name()
        .unwrap_or_else(|| panic!("a connection without a name"));
    let terms = vec!["oslo".to_owned()];
    let error = called(
        &shell,
        &destination,
        "GetInitialResultSet",
        &(terms,).to_variant(),
    )
    .err()
    .unwrap_or_else(|| panic!("a search answered without its places"));
    assert!(error.matches(gio::DBusError::Failed), "{}", said(&error));
    assert!(error.message().contains(UNREAD), "{}", error.message());
    own.unregister_object(registration)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let _ = own.close_sync(gio::Cancellable::NONE);
    let _ = shell.close_sync(gio::Cancellable::NONE);
}

/// A provider answers from the settings it is handed -- the launch's, here
/// of a memory backend of the test's own, which keeps Bergen alone -- not
/// from settings it opens anew. Technique: a state of its own; oracle: the
/// one place those settings keep.
fn handed() {
    let application = registered();
    let shell = shell();
    let settings = gio::Settings::with_backend(
        atomos_weather::settings::SCHEMA,
        &gio::memory_settings_backend_new(),
    );
    settings
        .set_strv(atomos_weather::settings::keys::PLACES, ["NO/Bergen"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // No current location among the results: the places kept alone.
    settings
        .set_boolean(atomos_weather::settings::keys::AUTOMATIC_LOCATION, false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let own = self::shell();
    let registration =
        search_provider::register(&own, &application, &crate::sources(), Places::of(&settings))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    let destination = own
        .unique_name()
        .unwrap_or_else(|| panic!("a connection without a name"));
    let found = called(
        &shell,
        &destination,
        "GetInitialResultSet",
        &(vec!["norway".to_owned()],).to_variant(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(strings(&found), vec!["place:NO/Bergen".to_owned()]);
    own.unregister_object(registration)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let _ = own.close_sync(gio::Cancellable::NONE);
    let _ = shell.close_sync(gio::Cancellable::NONE);
}

/// The provider is served where the application's
/// `org.freedesktop.Application` is, as the Desktop Entry Specification
/// asks of an interface the entry declares by `Implements=`, and the entry
/// declares it (decision 0262).
fn at_the_application_s_path() {
    assert_eq!(OBJECT, atomos_activation::object_path(SCHEMA));
    let entry = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/data/de.ts13.atomos.Weather.desktop.in"
    ))
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        entry.lines().any(|line| line
            == "Implements=org.gnome.Shell.SearchProvider2;de.ts13.atomos.Shell.DateMenu1;"),
        "the entry declares the provider"
    );
}
