// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider as the shell asks it: over the private bus, from a
//! connection of the test's own, each method of
//! `org.gnome.Shell.SearchProvider2` -- the results of the places kept,
//! their names and their forecasts as the service holds them, asked with
//! `Held` and never `Forecast`, and the place or the search they open.
//!
//! A test that judges what the service was asked asks a provider of the
//! application's served on a connection of its own, asking a fake service
//! of its own ([`Provided`]): the application's date menu asks the
//! process's fake whenever the places or the current location change, and
//! no asking but the provider's reaches the fake the test judges.

use std::collections::BTreeMap;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_forecasts_interface::call::Method;
use atomos_json::json;
use atomos_shell_model::provided::SEARCH as INTERFACE;
use atomos_weather::forecasts;
use atomos_weather::search_provider::{self, OBJECT, Places, UNREAD};
use atomos_weather::settings::SCHEMA;
use atomos_weather::window::{Location, Shown, Window};

use crate::service::{self, Answer, Fake, fake};
use crate::{OSLO, drained, in_oslo, registered, said, test, until_undrained};

/// The tests of the search provider.
pub(crate) fn provider_tests() -> Vec<Test> {
    vec![
        test("the_provider_finds_the_places_kept", results),
        test("the_provider_describes_from_what_is_held", metas),
        test("the_provider_opens_a_place_and_a_search", activated),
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

/// The answer of the provider `provided` serves to `method` with
/// `parameters`, asked from `shell` while the main context runs the
/// serving side.
fn asked(
    shell: &gio::DBusConnection,
    provided: &Provided,
    method: &str,
    parameters: &glib::Variant,
) -> glib::Variant {
    called(shell, &provided.name, method, parameters)
        .unwrap_or_else(|error| panic!("{method}: {}", said(&error)))
}

/// A provider of the tests' application served on a connection of the
/// test's own, on the places the launch handed it, asking a fake service
/// of the test's own: what that fake records is the provider's asking
/// alone.
struct Provided {
    /// The connection it is served on.
    connection: gio::DBusConnection,
    /// Its registration there.
    registration: gio::RegistrationId,
    /// The connection's unique name, which the shell calls.
    name: String,
    /// The fake service it asks.
    service: Fake,
}

impl Provided {
    /// The provider of the tests' application, served anew.
    fn new() -> Self {
        let application = registered();
        let service = service::own();
        let connection = shell();
        let registration = search_provider::register(
            &connection,
            &application,
            &crate::sources_of(&service),
            Places::of(&crate::launched()),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        let name = connection
            .unique_name()
            .unwrap_or_else(|| panic!("a connection without a name"))
            .to_string();
        Self {
            connection,
            registration,
            name,
            service,
        }
    }

    /// Takes the provider back and closes its connection.
    fn ended(self) {
        self.connection
            .unregister_object(self.registration)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let _ = self.connection.close_sync(gio::Cancellable::NONE);
    }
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

/// The provider's results: a place kept by its name, its state or its
/// country, a keyword alone, the narrower search; nothing fetched.
fn results() {
    let settings = in_oslo("hourly");
    settings
        .set_strv(atomos_weather::settings::keys::PLACES, [OSLO, "NO/Bergen"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let provided = Provided::new();
    let shell = shell();
    let initial = |terms: &[&str]| {
        strings(&asked(
            &shell,
            &provided,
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
        &provided,
        "GetSubsearchResultSet",
        &(previous, vec!["berg"]).to_variant(),
    ));
    assert_eq!(narrower, vec!["place:NO/Bergen".to_owned()]);
    let _ = shell.close_sync(gio::Cancellable::NONE);
    assert!(
        provided.service.seen().is_empty(),
        "a search asks the service nothing"
    );
    provided.ended();
}

/// The metas: one for each result asked, in its order -- GNOME Shell
/// refuses any other number -- each its name and the forecast held as its
/// description, asked with `Held` alone; a place without one held is
/// named without one, and a result that no longer resolves by its
/// identifier.
fn metas() {
    in_oslo("hourly");
    let provided = Provided::new();
    let shell = shell();
    let identifiers = vec![
        format!("place:{OSLO}"),
        "nothing".to_owned(),
        "place:XX/None".to_owned(),
    ];
    let answer = asked(
        &shell,
        &provided,
        "GetResultMetas",
        &(identifiers.clone(),).to_variant(),
    );
    let (metas,) = answer
        .get::<(Vec<BTreeMap<String, glib::Variant>>,)>()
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
    // The icon as the shell reads it, `gicon` (decision 0262): the
    // weather's own symbol.
    assert!(meta.contains_key("gicon"));
    assert_eq!(
        provided.service.seen(),
        vec!["de.ts13.atomos.Forecasts.Held"]
    );
    // Nothing held: the name alone, and the Weather's own picture.
    provided
        .service
        .answer(Answer::CURRENT, Answer::Error("NotHeld", json!({})));
    let answer = asked(
        &shell,
        &provided,
        "GetResultMetas",
        &(identifiers,).to_variant(),
    );
    let (metas,) = answer
        .get::<(Vec<BTreeMap<String, glib::Variant>>,)>()
        .unwrap_or_else(|| panic!("not (aa{{sv}})"));
    assert!(!metas[0].contains_key("description"));
    assert_eq!(
        provided.service.seen(),
        vec!["de.ts13.atomos.Forecasts.Held"]
    );
    // A silent service is waited for until the deadline, which ends the
    // call by its cause (§5d rule 45, the third kind): the service never
    // answers, so nothing but the deadline ends it -- not before it, which
    // load only lengthens -- and the place is named without a forecast. (A
    // count of the calls would race the fake's thread, which nothing it
    // answers orders after the deadline.)
    provided.service.answer(Answer::CURRENT, Answer::Silent);
    let began = std::time::Instant::now();
    let answer = asked(
        &shell,
        &provided,
        "GetResultMetas",
        &(vec![format!("place:{OSLO}")],).to_variant(),
    );
    let waited = began.elapsed();
    assert!(
        waited >= forecasts::deadline(Method::Held),
        "the call ended after {waited:?}, before its deadline"
    );
    let (metas,) = answer
        .get::<(Vec<BTreeMap<String, glib::Variant>>,)>()
        .unwrap_or_else(|| panic!("not (aa{{sv}})"));
    assert_eq!(metas[0]["name"].str(), Some("Oslo"));
    assert!(
        !metas[0].contains_key("description"),
        "a place whose forecast never came is described"
    );
    let _ = shell.close_sync(gio::Cancellable::NONE);
    provided.ended();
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
    let provided = Provided::new();
    let shell = shell();
    let _ = asked(
        &shell,
        &provided,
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
        &provided,
        "LaunchSearch",
        &(vec!["tromso"], 0_u32).to_variant(),
    );
    let popover = window.popover();
    until_undrained("the search", || popover.is_visible());
    assert_eq!(popover.entry().text(), "tromso");
    popover.popdown();
    // The current location, not known, is named but not described.
    let meta = |shell: &gio::DBusConnection| {
        let answer = asked(
            shell,
            &provided,
            "GetResultMetas",
            &(vec!["current"],).to_variant(),
        );
        let (metas,) = answer
            .get::<(Vec<BTreeMap<String, glib::Variant>>,)>()
            .unwrap_or_else(|| panic!("not (aa{{sv}})"));
        assert_eq!(metas.len(), 1);
        metas[0]["name"].str().map(str::to_owned)
    };
    assert_eq!(meta(&shell).as_deref(), Some("Current Location"));
    assert_eq!(provided.service.seen(), Vec::<String>::new());
    // The current location, known to the window, is a result, described
    // by the forecast held for the portal's position, not its city's.
    window.located(Ok(atomos_places::Coordinates {
        latitude: 59.95,
        longitude: 10.8,
    }));
    until_undrained("the current location's forecast", || !window.busy());
    assert!(matches!(window.location(), Location::Located(..)));
    assert_eq!(meta(&shell).as_deref(), Some("Oslo"));
    assert_eq!(provided.service.positions(), [(59.95, 10.8)]);
    settings
        .set_string(atomos_weather::settings::keys::SHOWN, "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let found = strings(&asked(
        &shell,
        &provided,
        "GetInitialResultSet",
        &(vec!["weather"],).to_variant(),
    ));
    assert_eq!(found, vec!["current".to_owned()]);
    let _ = asked(
        &shell,
        &provided,
        "ActivateResult",
        &("current", vec!["weather"], 0_u32).to_variant(),
    );
    until_undrained("the current location", || window.shown() == Shown::Current);
    application.activate_action("show-place", Some(&"rubbish".to_variant()));
    drained();
    assert_eq!(window.shown(), Shown::Current);
    window.destroy();
    let _ = shell.close_sync(gio::Cancellable::NONE);
    provided.ended();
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
        atomos_weather::settings::SCHEMA.word(),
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
/// declares it (decision 0262); the application's own, served as it
/// registers, answers the shell at its name there.
fn at_the_application_s_path() {
    assert_eq!(OBJECT, atomos_activation::object_path(SCHEMA.word()));
    in_oslo("hourly");
    registered();
    let shell = shell();
    let found = called(
        &shell,
        SCHEMA.word(),
        "GetInitialResultSet",
        &(vec!["oslo"],).to_variant(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(strings(&found), vec![format!("place:{OSLO}")]);
    let _ = shell.close_sync(gio::Cancellable::NONE);
    let entry = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/data/de.ts13.atomos.Weather.desktop.in"
    ))
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        entry.lines().any(|line| line
            == "Implements=org.gnome.Shell.SearchProvider2;de.ts13.atomos.DesktopShell.DateMenu1;"),
        "the entry declares the provider"
    );
}
