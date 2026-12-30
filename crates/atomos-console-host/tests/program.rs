// SPDX-License-Identifier: GPL-3.0-or-later

//! The program, `atomos-console-host`: it serves on the session bus it is
//! told of, the person's manager anchored on the system bus it is told of,
//! ends with the bus, and says why where it cannot serve.

/// The service manager of the test's own; the world of the service's
/// tests is not needed here.
#[path = "common/systemd.rs"]
mod systemd;

use std::process::Stdio;

use atomos_console_model::interface;
use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::specified;
use atomos_journal::message::console_host::CONSOLE_HOST_ENDED;
use atomos_testkit::bus::Bus;
use atomos_testkit::run::{Run, ended};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::user_manager::SystemManager;

use systemd::{Fault, SYSTEMD, State, Systemd, owner_until};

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
    let output = Run::new(PROGRAM)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("it ran");
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(ended_saying(&said, "DBUS_SESSION_BUS_ADDRESS"), "{said}");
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
    let system = SystemManager::played("console-host-starting");
    let mut client = Connection::open(bus.address(), Timeout::Answer.duration()).expect("a client");
    let mut child = atomos_testkit::run::command(PROGRAM)
        .env(atomos_testkit::bus::SESSION_BUS, bus.address())
        .env(atomos_testkit::bus::SYSTEM_BUS, system.address())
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
    let system = SystemManager::played("console-host-serves");
    let mut client = Connection::open(bus.address(), Timeout::Answer.duration()).expect("a client");
    let mut child = atomos_testkit::run::command(PROGRAM)
        .env(atomos_testkit::bus::SESSION_BUS, bus.address())
        .env(atomos_testkit::bus::SYSTEM_BUS, system.address())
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
    // It serves: a call is answered only from its loop, once it subscribed
    // to the manager and took up the shells running -- its name, taken
    // first, says neither.
    let ping = Message::method_call("/", interface::PING)
        .and_then(|call| call.with_interface(specified::PEER))
        .and_then(|call| call.with_destination(interface::NAME.word()))
        .expect("a call");
    assert_eq!(
        client
            .call(&ping, Timeout::Answer.duration())
            .expect("answered")
            .body()
            .expect("a body"),
        []
    );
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

#[test]
fn a_manager_that_lets_go_of_systemd_s_name_once_anchored_is_still_asked_by_its_own() {
    // The manager anchored is asked by its unique name, which it keeps
    // while it lives: it lets go of systemd's name as it answers
    // `Subscribe`, and the service takes up its shells from it all the
    // same, and serves.
    let mut bus = Bus::start("console-host-leaving");
    let systemd = Systemd::start(
        bus.address(),
        State {
            fault: Fault::Leaving,
            ..State::default()
        },
    );
    let system = SystemManager::played("console-host-leaving");
    // The session's side, apart: the service watched taking its name and
    // serving while the manager lets go of systemd's, and the session then
    // ended -- the bus with it, and the service.
    let address = bus.address().to_owned();
    let watched = address.clone();
    let session = std::thread::spawn(move || {
        let mut client = Connection::open(&watched, Timeout::Answer.duration()).expect("a client");
        assert!(
            owner_until(
                &mut client,
                interface::NAME.word(),
                true,
                Timeout::Start.duration()
            ),
            "it took no name"
        );
        let ping = Message::method_call("/", interface::PING)
            .and_then(|call| call.with_interface(specified::PEER))
            .and_then(|call| call.with_destination(interface::NAME.word()))
            .expect("a call");
        assert!(
            client.call(&ping, Timeout::Answer.duration()).is_ok(),
            "it serves"
        );
        assert!(
            owner_until(&mut client, SYSTEMD, false, Timeout::Answer.duration()),
            "the manager let go of systemd's name"
        );
        drop(systemd);
        bus.stop();
    });
    let output = Run::new(PROGRAM)
        .env(atomos_testkit::bus::SESSION_BUS, &address)
        .env(atomos_testkit::bus::SYSTEM_BUS, system.address())
        .env("SHELL", "/bin/sh")
        .timeout(Timeout::Start)
        .output()
        .expect("it ran");
    session.join().expect("the session's side");
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{said}");
    assert_eq!(said, "");
}

#[test]
fn a_holder_of_systemd_s_name_pid_1_does_not_name_ends_it_with_the_impostor_s_word() {
    // attack-r19-1: another program of the person's holds systemd's name on
    // the session bus; the system's manager names another process the main
    // process of user@<uid>.service. The service asks it nothing, and says
    // why.
    let mut bus = Bus::start("console-host-impostor");
    let systemd = Systemd::start(bus.address(), State::default());
    let system = SystemManager::played("console-host-impostor");
    system.names(1);
    let output = Run::new(PROGRAM)
        .env(atomos_testkit::bus::SESSION_BUS, bus.address())
        .env(atomos_testkit::bus::SYSTEM_BUS, system.address())
        .env("SHELL", "/bin/sh")
        .output()
        .expect("it ran");
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        ended_saying(
            &said,
            "the service manager could not be followed: the person's service manager was not \
             anchored: "
        ) && said.contains(
            "holding systemd's name, is not process 1, which the system's manager runs as user@"
        ),
        "{said}"
    );
    assert!(
        systemd.state.lock().expect("the state").started.is_empty(),
        "nothing was started"
    );
    drop(systemd);
    bus.stop();
}

#[test]
fn a_system_bus_it_cannot_reach_ends_it_with_the_reason() {
    let mut bus = Bus::start("console-host-no-system");
    let systemd = Systemd::start(bus.address(), State::default());
    let output = Run::new(PROGRAM)
        .env(atomos_testkit::bus::SESSION_BUS, bus.address())
        .env("SHELL", "/bin/sh")
        .output()
        .expect("it ran");
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        ended_saying(&said, "the system bus could not be reached: "),
        "{said}"
    );
    drop(systemd);
    bus.stop();
}
