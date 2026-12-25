// SPDX-License-Identifier: Apache-2.0

//! A person's session started through systemd on a bus of the test's own --
//! a system bus of atomos's own broker, whose policy lets the test's systemd
//! alone own systemd's name:
//! `StartUnit` of the session unit's instance for the account, in mode
//! `replace`; and a bus that is not there, said.

use std::sync::mpsc;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::Value;
use atomos_login::session::{Sessions as _, Systemd};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::timeout::Timeout;

/// A systemd on the bus: each `StartUnit` answered with a job and its unit
/// and mode sent to `started`.
fn systemd(address: &str, started: mpsc::Sender<(String, String)>) {
    let patience = Timeout::Answer.duration();
    let mut connection = Connection::open(address, patience).expect("connected");
    assert_eq!(
        connection
            .request_name(
                ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1"),
                2 | 4,
                patience,
            )
            .expect("the name"),
        1
    );
    std::thread::spawn(move || {
        while let Ok(received) = connection.receive(patience) {
            let Some(call) = received else {
                continue;
            };
            let asked = call.kind() == Kind::MethodCall
                && call
                    .interface()
                    .is_some_and(|interface| *interface == "org.freedesktop.systemd1.Manager")
                && call.member().is_some_and(|member| *member == "StartUnit");
            if let ([unit, mode], true) = (call.body().expect("its body"), asked) {
                let _ = started.send((
                    unit.string().expect("a unit").to_owned(),
                    mode.string().expect("a mode").to_owned(),
                ));
                let job = ObjectPath::read("/org/freedesktop/systemd1/job/1").expect("a path");
                let answer = Message::method_return(&call)
                    .and_then(|answer| answer.with_body(vec![Value::from(job)]))
                    .expect("an answer");
                let _ = connection.send(&answer, patience);
            }
        }
    });
}

/// Verifies: REQ-LOGIN-40. Technique: scenario.
/// Oracle: observation (the `StartUnit` call a systemd on the test's bus receives).
#[test]
fn the_session_unit_of_the_person_is_started() {
    let bus = Bus::configured(
        "login",
        Configuration::system().owning("org.freedesktop.systemd1"),
    );
    let (started, heard) = mpsc::channel();
    systemd(bus.address(), started);
    let systemd = Systemd {
        address: bus.address().to_owned(),
    };
    systemd.start("alice").expect("started");
    assert_eq!(
        atomos_testkit::waited::received(&heard, Timeout::Answer),
        Ok((
            "atomos-desktop@alice.service".to_owned(),
            "replace".to_owned()
        ))
    );
}

#[test]
fn a_bus_that_is_not_there_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let systemd = Systemd {
        address: format!("unix:path={}", directory.path().join("none").display()),
    };
    assert!(systemd.start("alice").is_err());
}
