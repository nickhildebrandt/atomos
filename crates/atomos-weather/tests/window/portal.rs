// SPDX-License-Identifier: GPL-3.0-or-later

//! The current location from a fake desktop portal on the private bus:
//! `org.freedesktop.portal.Location` answering a session, its start and
//! its positions as the test sets them, on a connection of its own, as
//! `xdg-desktop-portal` would.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::{BUS, answered_through, followed};
use atomos_weather::portal::{self, Watch};
use atomos_weather::window::{Location, Shown};

use crate::service::{Answer, fake};
use crate::{OSLO, drained, fresh_settings, in_oslo, said, test, until_undrained, window_with};

/// The tests of the portal.
pub(crate) fn portal_tests() -> Vec<Test> {
    vec![
        test("the_portal_s_position_is_shown", located),
        test("a_refused_location_is_not_available", refused),
        test("a_malformed_portal_is_not_available", malformed),
        test("a_session_made_after_its_watch_is_closed", late),
        test("the_current_location_shown_last_holds_nothing_up", awaited),
    ]
}

/// How the fake portal behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    /// It starts the session and says Oslo's position.
    Locates,
    /// It refuses the start.
    Refuses,
    /// It answers `CreateSession` with a string.
    Malformed,
    /// It makes the session, answers `CreateSession` only when the test
    /// releases the answer, and then says Oslo's position.
    Late,
}

/// What the fake portal was asked, and the answer it holds back.
#[derive(Default)]
struct Seen {
    /// Each call: its method and the token or the path it names.
    calls: Vec<String>,
    /// The answers of `CreateSession` held back, each with its session's
    /// path.
    held: Vec<(gio::DBusMethodInvocation, String)>,
}

/// The fake portal's interfaces, `HANDLE` the type of the session's handle
/// it answers.
const INTROSPECTION: &str = r#"<node>
  <interface name="org.freedesktop.portal.Location">
    <method name="CreateSession">
      <arg type="a{sv}" name="options" direction="in"/>
      <arg type="HANDLE" name="handle" direction="out"/>
    </method>
    <method name="Start">
      <arg type="o" name="session_handle" direction="in"/>
      <arg type="s" name="parent_window" direction="in"/>
      <arg type="a{sv}" name="options" direction="in"/>
      <arg type="o" name="handle" direction="out"/>
    </method>
    <signal name="LocationUpdated">
      <arg type="o" name="session_handle"/>
      <arg type="a{sv}" name="location"/>
    </signal>
  </interface>
  <interface name="org.freedesktop.portal.Session">
    <method name="Close"/>
  </interface>
</node>"#;

/// The fake portal, served on a connection of its own while it lives.
struct Portal {
    /// Its connection.
    connection: gio::DBusConnection,
    /// Its object.
    registration: Option<gio::RegistrationId>,
    /// What it was asked.
    seen: Rc<RefCell<Seen>>,
}

impl Portal {
    /// The calls it was asked, each its method and the token or path.
    fn calls(&self) -> Vec<String> {
        self.seen.borrow().calls.clone()
    }

    /// Answers every `CreateSession` held back.
    fn release(&self) {
        let held = std::mem::take(&mut self.seen.borrow_mut().held);
        for (invocation, session) in held {
            let path = glib::variant::ObjectPath::try_from(session)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            invocation.return_value(Some(&(path,).to_variant()));
        }
    }
}

impl Drop for Portal {
    fn drop(&mut self) {
        if let Some(registration) = self.registration.take() {
            let _ = self.connection.unregister_object(registration);
        }
        let _ = self.connection.close_sync(gio::Cancellable::NONE);
        // A drain's failure is a panic, which in a test already failing
        // would abort the run: the close is drained only where none is.
        if !std::thread::panicking() {
            drained();
        }
    }
}

/// The fake portal, behaving as `behaviour` says.
fn portal(behaviour: Behaviour) -> Portal {
    let address = gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let connection = gio::DBusConnection::for_address_sync(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let owned = connection
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "RequestName",
            Some(&(portal::BUS_NAME, 4_u32).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(owned.get::<(u32,)>(), Some((1,)), "the portal's name owned");
    let node = gio::DBusNodeInfo::for_xml(&INTROSPECTION.replace(
        "HANDLE",
        if behaviour == Behaviour::Malformed {
            "s"
        } else {
            "o"
        },
    ))
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let interface = node
        .lookup_interface(portal::INTERFACE)
        .unwrap_or_else(|| panic!("no interface"));
    let session = node
        .lookup_interface(portal::SESSION)
        .unwrap_or_else(|| panic!("no session interface"));
    let seen = Rc::new(RefCell::new(Seen::default()));
    let asked = seen.clone();
    let registration = connection
        .register_object(portal::OBJECT, &interface)
        .method_call(
            move |connection, sender, _, _, method, parameters, invocation| {
                answered(
                    &Answering {
                        connection: &connection,
                        behaviour,
                        session: &session,
                        seen: &asked,
                    },
                    &portal::escaped(sender.unwrap_or_default()),
                    method,
                    &parameters,
                    invocation,
                );
            },
        )
        .build()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    Portal {
        connection,
        registration: Some(registration),
        seen,
    }
}

/// The fake portal as its methods see it, answering a call.
struct Answering<'a> {
    /// Its connection.
    connection: &'a gio::DBusConnection,
    /// How it behaves.
    behaviour: Behaviour,
    /// The session's interface, served at each session's path.
    session: &'a gio::DBusInterfaceInfo,
    /// What it was asked.
    seen: &'a Rc<RefCell<Seen>>,
}

/// The portal's position is the current location, shown with the city
/// nearest it; the window's closing closes the session.
fn located() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let portal = portal(Behaviour::Locates);
    let window = window_with(&fresh_settings());
    until_undrained("the position", || {
        matches!(window.location(), Location::Located(..)) && !window.busy()
    });
    assert_eq!(window.shown(), Shown::Current);
    assert_eq!(
        window.located_city().map(|city| city.identifier),
        Some(OSLO)
    );
    assert_eq!(
        window.report().map(|report| report.place()).as_deref(),
        Some("Oslo, Norway")
    );
    // A position no city is near -- which no portal says, its positions
    // read to their ranges -- is the current location itself, in the
    // system's zone.
    window.located(Ok(atomos_places::Coordinates {
        latitude: f64::NAN,
        longitude: f64::NAN,
    }));
    until_undrained("the position's forecast", || !window.busy());
    assert_eq!(window.shown(), Shown::Current);
    assert_eq!(window.located_city().map(|city| city.identifier), None);
    assert_eq!(window.current_location().description(), "\u{2014}");
    assert_eq!(
        window.report().map(|report| report.place()).as_deref(),
        Some("Current Location")
    );
    window.destroy();
    drained();
    drop(portal);
}

/// A start the portal refuses leaves the current location not available.
fn refused() {
    let portal = portal(Behaviour::Refuses);
    let window = window_with(&fresh_settings());
    until_undrained("the refusal", || window.location() == Location::Unavailable);
    assert_eq!(window.located_city().map(|city| city.identifier), None);
    window.destroy();
    drop(portal);
}

/// A session that is no object path leaves it not available; positions of
/// a watch dropped are not said.
fn malformed() {
    let portal = portal(Behaviour::Malformed);
    let window = window_with(&fresh_settings());
    until_undrained("the malformed answer", || {
        window.location() == Location::Unavailable
    });
    window.destroy();
    let connection = crate::registered()
        .dbus_connection()
        .unwrap_or_else(|| panic!("no bus"));
    // The portal gone from the bus, the session a watch asks for is
    // refused by the bus itself.
    let leaving = followed(&connection, portal::BUS_NAME);
    drop(portal);
    leaving.until_gone();
    let said_updates = Rc::new(RefCell::new(Vec::new()));
    let noted = said_updates.clone();
    let watch: Watch = portal::watch(&connection, "dropped", move |update| {
        noted.borrow_mut().push(update.is_ok());
    });
    drop(watch);
    // The refusal taken in: a watch dropped says nothing of it.
    answered_through(&connection, BUS);
    assert!(said_updates.borrow().is_empty());
}

/// The fake portal's answer to `method` from `sender`, behaving as its
/// behaviour says, and kept in what it was asked.
fn answered(
    portal: &Answering<'_>,
    sender: &str,
    method: &str,
    parameters: &glib::Variant,
    invocation: gio::DBusMethodInvocation,
) {
    let Answering {
        connection,
        behaviour,
        ..
    } = *portal;
    let token = |index: usize, key: &str| {
        glib::VariantDict::new(Some(&parameters.child_value(index)))
            .lookup::<String>(key)
            .ok()
            .flatten()
            .unwrap_or_default()
    };
    let path = |path: String| {
        glib::variant::ObjectPath::try_from(path).unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let session = || {
        let token = token(0, "session_handle_token");
        portal
            .seen
            .borrow_mut()
            .calls
            .push(format!("CreateSession {token}"));
        format!("{}/session/{sender}/{token}", portal::OBJECT)
    };
    match (method, behaviour) {
        ("CreateSession", Behaviour::Malformed) => {
            invocation.return_value(Some(&("no session",).to_variant()));
        }
        ("CreateSession", Behaviour::Late) => {
            let session = session();
            served(portal, &session);
            portal.seen.borrow_mut().held.push((invocation, session));
        }
        ("CreateSession", _) => {
            invocation.return_value(Some(&(path(session()),).to_variant()));
        }
        ("Start", _) => {
            let request = format!(
                "{}/request/{sender}/{}",
                portal::OBJECT,
                token(2, "handle_token")
            );
            invocation.return_value(Some(&(path(request.clone()),).to_variant()));
            started(connection, behaviour, &request, parameters.child_value(0));
        }
        _ => invocation.return_error(gio::DBusError::UnknownMethod, method),
    }
}

/// Serves the session at `path`, its `Close` kept in what the fake portal
/// was asked.
fn served(portal: &Answering<'_>, path: &str) {
    let seen = portal.seen.clone();
    let closed = path.to_owned();
    let _ = portal
        .connection
        .register_object(path, portal.session)
        .method_call(move |_, _, _, _, method, _, invocation| {
            seen.borrow_mut().calls.push(format!("{method} {closed}"));
            invocation.return_value(None);
        })
        .build()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// What the fake portal says after a start: the request's response, and
/// for a portal that locates, a position of another session and Oslo's of
/// this one.
fn started(
    connection: &gio::DBusConnection,
    behaviour: Behaviour,
    request: &str,
    session: glib::Variant,
) {
    let response: u32 = if behaviour == Behaviour::Refuses {
        2
    } else {
        0
    };
    let results = glib::VariantDict::new(None).end();
    let _ = connection.emit_signal(
        None,
        request,
        portal::REQUEST,
        "Response",
        Some(&glib::Variant::tuple_from_iter([
            response.to_variant(),
            results,
        ])),
    );
    if !matches!(behaviour, Behaviour::Locates | Behaviour::Late) {
        return;
    }
    let elsewhere = glib::variant::ObjectPath::try_from(
        "/org/freedesktop/portal/desktop/session/other/one".to_owned(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let position = |latitude: f64, longitude: f64| {
        let position = glib::VariantDict::new(None);
        position.insert("Latitude", latitude);
        position.insert("Longitude", longitude);
        position.insert("Accuracy", 5000.0_f64);
        position.end()
    };
    for (handle, at) in [
        (elsewhere.to_variant(), position(-33.9, 151.2)),
        (session, position(59.91, 10.75)),
    ] {
        let _ = connection.emit_signal(
            None,
            portal::OBJECT,
            portal::INTERFACE,
            "LocationUpdated",
            Some(&glib::Variant::tuple_from_iter([handle, at])),
        );
    }
}

/// Every watch names its session by a token of its own; a session the
/// portal makes after its watch was dropped is closed at once, and nothing
/// of it is said.
fn late() {
    let portal = portal(Behaviour::Late);
    let connection = crate::registered()
        .dbus_connection()
        .unwrap_or_else(|| panic!("no bus"));
    let said_updates = Rc::new(RefCell::new(Vec::new()));
    let noted = said_updates.clone();
    let watch = portal::watch(&connection, "late", move |update| {
        noted.borrow_mut().push(update.is_ok());
    });
    let other = portal::watch(&connection, "late", |_| {});
    assert_ne!(watch.token(), other.token());
    drop(other);
    until_undrained("the session asked for", || {
        portal
            .calls()
            .contains(&format!("CreateSession {}", watch.token()))
    });
    let token = watch.token().to_owned();
    drop(watch);
    portal.release();
    until_undrained("the late session closed", || {
        portal
            .calls()
            .iter()
            .any(|call| call.starts_with("Close ") && call.ends_with(&token))
    });
    drained();
    assert!(said_updates.borrow().is_empty());
    drop(portal);
}

/// Where the current location was shown last, the window does not wait for
/// the portal: it shows the place kept at once, the setting still naming
/// the current location, and the current location once the portal says
/// where the machine is.
fn awaited() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let portal = portal(Behaviour::Late);
    let settings = in_oslo("hourly");
    settings
        .set_string(atomos_weather::settings::keys::SHOWN, "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_with(&settings);
    assert_eq!(window.page_name().as_deref(), Some("place"));
    assert_eq!(window.shown(), Shown::Place(OSLO.to_owned()));
    assert_eq!(settings.string(atomos_weather::settings::keys::SHOWN), "");
    until_undrained("the session asked for", || {
        portal
            .calls()
            .iter()
            .any(|call| call.starts_with("CreateSession"))
    });
    portal.release();
    until_undrained("the current location shown", || {
        window.shown() == Shown::Current && !window.busy()
    });
    window.destroy();
    drained();
    drop(portal);
}
