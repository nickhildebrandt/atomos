// SPDX-License-Identifier: GPL-3.0-or-later

//! The program, `atomos-console-host`: it serves on the session bus it is
//! told of, ends with the bus, and says why where it cannot serve.

/// The service manager of the test's own; the world of the service's
/// tests is not needed here.
#[path = "common/systemd.rs"]
mod systemd;

use std::process::Stdio;

use atomos_console_model::interface;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_dbus::specified;
use atomos_journal::message::console_host::CONSOLE_HOST_ENDED;
use atomos_testkit::run::{Run, ended};
use atomos_testkit::timeout::Timeout;
use atomos_testkit_bus::bus::Bus;

use systemd::{Fault, State, Systemd, owner_until};

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-console-host");

/// Whether `said`, the program's standard error, is the one entry of its
/// end, at error priority, as a stream shows it -- `<3>[name] text` --
/// naming `data`.
fn ended_saying(said: &str, data: &str) -> bool {
    said.lines().count() == 1
        && said.starts_with(&format!("<3>[{}] ", CONSOLE_HOST_ENDED.name))
        && said.contains(data)
}

#[test]
fn without_a_session_bus_it_says_so() {
    // Neither named nor in a runtime directory.
    let output = Run::new(PROGRAM)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .expect("it ran");
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        ended_saying(
            &said,
            "neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR names the session bus"
        ),
        "{said}"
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
        ended_saying(&said, "the session bus failed: the bus at "),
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
        .env(atomos_testkit::run::SESSION_BUS, bus.address())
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
            interface::NAME.word(),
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
        .env(atomos_testkit::run::SESSION_BUS, bus.address())
        .env("SHELL", "/bin/sh")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    assert!(
        owner_until(
            &mut client,
            interface::NAME.word(),
            true,
            Timeout::Start.duration()
        ),
        "it took no name"
    );
    // It serves: a call of its own is answered only from its loop, once it
    // subscribed to the manager and took up the shells running -- neither
    // its name, taken first, nor Peer's Ping, which its connection answers
    // wherever the program is, says so.
    let unheard = Message::method_call("/", "Unheard")
        .and_then(|call| call.with_destination(interface::NAME.word()))
        .expect("a call");
    assert!(matches!(
        client.call(&unheard, Timeout::Answer.duration()),
        Err(connection::Error::Refused { name, .. }) if name == specified::UNKNOWN_METHOD.word()
    ));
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
    // Nothing but the call it refused.
    assert_eq!(
        said,
        "<5>[console-host-call-refused] refused Unheard: there is no method \"Unheard\" here\n"
    );
}

#[test]
fn a_manager_that_leaves_once_it_answered_is_said_gone_by_the_bus_s_word() {
    // Breaker of the reading the service once had: it asked the bus who
    // holds the manager's name after `Subscribe` was answered, and read the
    // answer "nobody" as an answer of the wrong shape. The manager's name is
    // now the sender of the answer itself; the call after it finds nobody
    // holding the name, and the service says what the bus said.
    let mut bus = Bus::start("console-host-leaving");
    let systemd = Systemd::start(
        bus.address(),
        State {
            fault: Fault::Leaving,
            ..State::default()
        },
    );
    let output = Run::new(PROGRAM)
        .env(atomos_testkit::run::SESSION_BUS, bus.address())
        .env("SHELL", "/bin/sh")
        .output()
        .expect("it ran");
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        ended_saying(
            &said,
            "the service manager could not be followed: the service manager could not be \
             asked: the call was refused as org.freedesktop.DBus.Error.ServiceUnknown"
        ),
        "{said}"
    );
    drop(systemd);
    bus.stop();
}
