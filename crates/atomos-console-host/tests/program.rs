// SPDX-License-Identifier: GPL-3.0-or-later

//! The program, `atomos-console-host`: it serves on the session bus it is
//! told of, ends with the bus, and says why where it cannot serve.

/// The service manager of the test's own; the world of the service's
/// tests is not needed here.
#[path = "common/systemd.rs"]
mod systemd;

use std::process::Stdio;

use atomos_console_model::interface;
use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_testkit::bus::Bus;
use atomos_testkit::run::{Run, ended};
use atomos_testkit::timeout::Timeout;

use systemd::{Fault, State, Systemd, owner_until};

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-console-host");

#[test]
fn without_a_session_bus_it_says_so() {
    let output = Run::new(PROGRAM)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("it ran");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "<3>atomos-console-host: no session bus is named (DBUS_SESSION_BUS_ADDRESS)\n"
    );
}

#[test]
fn a_bus_it_cannot_reach_ends_it_with_the_reason() {
    // A bus that was, its socket's file left and nobody listening.
    let mut bus = Bus::start("console-host-gone");
    bus.stop();
    let output = Run::new(PROGRAM)
        .env("DBUS_SESSION_BUS_ADDRESS", bus.address())
        .output()
        .expect("it ran");
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.starts_with("<3>atomos-console-host: the session bus failed: the bus at "),
        "{said}"
    );
}

#[test]
fn a_session_that_ends_while_it_starts_ends_it_normally() {
    let mut bus = Bus::start("console-host-starting");
    let systemd = Systemd::start(
        bus.address(),
        State {
            fault: Fault::Deaf,
            ..State::default()
        },
    );
    let mut client = Connection::open(bus.address(), Timeout::Answer.duration()).expect("a client");
    let mut child = atomos_testkit::run::command(PROGRAM)
        .env(atomos_testkit::bus::SESSION_BUS, bus.address())
        .env("SHELL", "/bin/sh")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    // Its name taken, it waits for the manager's answer to `Subscribe`,
    // which never comes; the session ends meanwhile.
    assert!(
        owner_until(
            &mut client,
            interface::NAME,
            true,
            Timeout::Start.duration()
        ),
        "it took no name"
    );
    bus.stop();
    drop(systemd);
    assert!(
        ended(&child, Timeout::Start).expect("waited"),
        "it ends with its bus"
    );
    let status = child.wait().expect("reaped");
    let mut said = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().expect("its errors"), &mut said)
        .expect("read");
    assert_eq!(status.code(), Some(0), "{said}");
    assert_eq!(said, "");
}

#[test]
fn it_serves_until_the_bus_ends() {
    let mut bus = Bus::start("console-host-serves");
    let systemd = Systemd::start(bus.address(), State::default());
    let mut client = Connection::open(bus.address(), Timeout::Answer.duration()).expect("a client");
    let mut child = atomos_testkit::run::command(PROGRAM)
        .env(atomos_testkit::bus::SESSION_BUS, bus.address())
        .env("SHELL", "/bin/sh")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    assert!(
        owner_until(
            &mut client,
            interface::NAME,
            true,
            Timeout::Start.duration()
        ),
        "it took no name"
    );
    // Its name taken, it subscribes to the manager, asks the bus for the
    // manager's unique name and lists the shells it finds, and only then
    // answers calls: its answer to `Ping` is its word that it serves. A
    // manager gone before it asked the bus would leave its name with no
    // owner, and the service failing to subscribe, not serving.
    let ping = Message::method_call("/", interface::PING)
        .and_then(|call| call.with_interface(interface::PEER))
        .and_then(|call| call.with_destination(interface::NAME))
        .expect("a call");
    let answer = client
        .call(&ping, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("it serves: {}", atomos_error::said(&error)));
    assert_eq!(answer.body().expect("a body"), []);
    // The session ends: the bus with it, and the service, normally.
    drop(systemd);
    bus.stop();
    assert!(
        ended(&child, Timeout::Start).expect("waited"),
        "it ends with its bus"
    );
    let status = child.wait().expect("reaped");
    let mut said = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().expect("its errors"), &mut said)
        .expect("read");
    assert_eq!(status.code(), Some(0), "{said}");
    assert_eq!(said, "");
}
