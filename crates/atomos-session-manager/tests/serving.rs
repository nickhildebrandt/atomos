// SPDX-License-Identifier: Apache-2.0

//! The service as a peer on the session bus: its name, its places, its
//! objects' standard interfaces and its life under systemd.
//!
//! Oracles: the D-Bus Specification (every object answers `Introspect` and
//! `Peer.Ping`; an introspection is the format of its DTD, its children
//! named), gnome-session's interface as GTK and the shell read it, and
//! `sd_notify(3)`'s watchdog.

mod common;

use std::time::Duration;

use atomos_dbus::value::Value;
use atomos_session_manager::ending::ASKED_AT_MOST;
use atomos_session_manager::interface::{INTERFACE, NAME, PATH};
use atomos_session_manager::program::{Error, Places, Service};
use atomos_testkit::bus::{Bus, Configuration};

use common::{Journal, LOGOUT, Said, Session, refused, value};

/// The environment `pairs` give.
fn environment(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    move |name| {
        pairs
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| (*value).to_owned())
    }
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn the_places_are_the_buses_the_environment_names() {
    // Partition: the system bus named or the specification's, the session
    // bus named or not.
    let places = Places::of(
        1000,
        environment(&[("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/session/bus")]),
    )
    .expect("places");
    assert_eq!(
        places,
        Places {
            system_bus: "unix:path=/run/dbus/system_bus_socket".to_owned(),
            session_bus: "unix:path=/run/session/bus".to_owned(),
            uid: 1000,
            asked_at_most: ASKED_AT_MOST,
            processes: "/proc".into(),
        }
    );
    let named = Places::of(
        7,
        environment(&[
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/s"),
            ("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/y"),
        ]),
    )
    .expect("places");
    assert_eq!(named.system_bus, "unix:path=/y");
    assert!(matches!(
        Places::of(1000, environment(&[])),
        Err(Error::NoSessionBus)
    ));
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn a_second_service_finds_the_name_held_and_ends() {
    let session = Session::serving(&Said::desktop());
    let places = Places {
        system_bus: session.system.address().to_owned(),
        session_bus: session.bus.address().to_owned(),
        uid: 1000,
        asked_at_most: ASKED_AT_MOST,
        processes: "/proc".into(),
    };
    let mut journal = Journal::default();
    assert!(matches!(
        Service::start(&places, &mut journal),
        Err(Error::Taken { name }) if name == NAME.word()
    ));
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn a_bus_that_cannot_be_reached_ends_the_start() {
    let system = Bus::configured("session-manager-alone", Configuration::system());
    let places = Places {
        system_bus: system.address().to_owned(),
        session_bus: "unix:path=/nonexistent/atomos-session-manager/bus".to_owned(),
        uid: 1000,
        asked_at_most: ASKED_AT_MOST,
        processes: "/proc".into(),
    };
    assert!(matches!(
        Service::start(&places, &mut Journal::default()),
        Err(Error::Bus { bus: "session", .. })
    ));
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn the_service_ends_when_its_session_bus_goes() {
    let session = Session::serving(&Said::desktop());
    session
        .journal
        .awaited("serving org.gnome.SessionManager for the person 1000");
    assert!(matches!(
        session.ended(),
        Err(Error::Bus { bus: "session", .. })
    ));
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn the_objects_introspect_as_their_interfaces_with_each_inhibition_a_child() {
    let mut session = Session::serving(&Said::desktop());
    let cookie = session.inhibit("de.ts13.atomos.Files", "Copying", LOGOUT);
    let introspected = |session: &mut Session, path: &str| {
        let Value::String(text) = value(Session::call_at(
            &mut session.app,
            path,
            "org.freedesktop.DBus.Introspectable",
            "Introspect",
            Vec::new(),
        )) else {
            panic!("a string");
        };
        text
    };
    let manager = introspected(&mut session, PATH);
    for part in [
        "<interface name=\"org.gnome.SessionManager\">",
        "<method name=\"Inhibit\">",
        "<arg name=\"toplevel_xid\" type=\"u\" direction=\"in\"/>",
        "<signal name=\"InhibitorAdded\">",
        "<property name=\"InhibitedActions\" type=\"u\" access=\"read\"/>",
        "<method name=\"Suspend\"/>",
        "<method name=\"CanSuspend\">\n      <arg name=\"availability\" type=\"u\" direction=\"out\"/>",
        "<method name=\"CanShutdown\">\n      <arg name=\"availability\" type=\"u\" direction=\"out\"/>",
        "<method name=\"CanReboot\">\n      <arg name=\"availability\" type=\"u\" direction=\"out\"/>",
        &format!("<node name=\"Inhibitor{cookie}\"/>"),
    ] {
        assert!(manager.contains(part), "{part} in {manager}");
    }
    assert!(manager.starts_with("<node>\n") && manager.ends_with("</node>\n"));
    let inhibitor = introspected(
        &mut session,
        &format!("/org/gnome/SessionManager/Inhibitor{cookie}"),
    );
    assert!(
        inhibitor.contains("<method name=\"GetAppId\">"),
        "{inhibitor}"
    );
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn every_object_answers_the_standard_interfaces_and_refuses_what_it_has_not() {
    let mut session = Session::serving(&Said::desktop());
    Session::call_at(
        &mut session.app,
        PATH,
        "org.freedesktop.DBus.Peer",
        "Ping",
        Vec::new(),
    )
    .expect("pinged");
    for (path, interface, member, error) in [
        (
            PATH,
            INTERFACE,
            "RegisterClient",
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
        (
            "/org/gnome/SessionManager/Inhibitor7",
            "org.gnome.SessionManager.Inhibitor",
            "GetAppId",
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            "/org/gnome/SessionManager/Inhibitor07",
            "org.gnome.SessionManager.Inhibitor",
            "GetAppId",
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            "/",
            INTERFACE,
            "Logout",
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            PATH,
            "org.freedesktop.DBus.Peer",
            "GetMachineId",
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
    ] {
        assert_eq!(
            refused(Session::call_at(
                &mut session.app,
                path,
                interface,
                member,
                Vec::new()
            )),
            error,
            "{member} at {path}"
        );
    }
    let properties = "org.freedesktop.DBus.Properties";
    let all = value(Session::call_at(
        &mut session.app,
        PATH,
        properties,
        "GetAll",
        vec![INTERFACE.into()],
    ));
    assert_eq!(
        all.array()
            .and_then(|all| all.entry("InhibitedActions"))
            .and_then(Value::variant)
            .and_then(Value::uint32),
        Some(0)
    );
    for (body, error) in [
        (
            vec![Value::from(INTERFACE), "Renderer".into()],
            "org.freedesktop.DBus.Error.UnknownProperty",
        ),
        (
            vec![Value::from("org.gnome.Other"), "InhibitedActions".into()],
            "org.freedesktop.DBus.Error.UnknownInterface",
        ),
        (
            vec![Value::from(7_u32)],
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
    ] {
        assert_eq!(
            refused(Session::call_at(
                &mut session.app,
                PATH,
                properties,
                "Get",
                body
            )),
            error
        );
    }
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn systemd_is_told_the_service_lives_at_half_its_watchdog_s_time() {
    let session = Session::watched(&Said::desktop(), Some(Duration::from_millis(100)));
    session.awaited("three beats", || {
        session
            .told
            .lock()
            .expect("told")
            .iter()
            .filter(|told| *told == "WATCHDOG=1")
            .count()
            >= 3
    });
}
