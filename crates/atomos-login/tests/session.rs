// SPDX-License-Identifier: Apache-2.0

//! A person's session started through systemd on a bus of the test's own:
//! `StartUnit` of the session unit's instance for the account, in mode
//! `replace`; and a bus that is not there, said.

use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::Value;
use atomos_login::session::{Sessions as _, Systemd};
use atomos_testkit::timeout::Timeout;

/// A bus of the test's own, gone with the test.
struct Bus {
    daemon: Child,
    _directory: tempfile::TempDir,
    address: String,
}

impl Bus {
    fn start() -> Self {
        let directory = tempfile::Builder::new()
            .prefix("atomos-login-")
            .tempdir()
            .expect("a directory");
        let mut daemon = Command::new("dbus-daemon")
            .arg("--session")
            .arg("--nofork")
            .arg("--nopidfile")
            .arg("--print-address=1")
            .arg(format!(
                "--address=unix:path={}",
                directory.path().join("bus").display()
            ))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("dbus-daemon");
        let mut address = String::new();
        BufReader::new(daemon.stdout.take().expect("its output"))
            .read_line(&mut address)
            .expect("its address");
        Self {
            daemon,
            _directory: directory,
            address: address.trim().to_owned(),
        }
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

/// A systemd on the bus: each `StartUnit` answered with a job and its unit
/// and mode sent to `started`.
fn systemd(address: &str, started: mpsc::Sender<(String, String)>) {
    let patience = Timeout::Answer.duration();
    let mut connection = Connection::open(address, patience).expect("connected");
    assert_eq!(
        connection
            .request_name("org.freedesktop.systemd1", 2 | 4, patience)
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

#[test]
fn the_session_unit_of_the_person_is_started() {
    let bus = Bus::start();
    let (started, heard) = mpsc::channel();
    systemd(&bus.address, started);
    let systemd = Systemd {
        address: bus.address.clone(),
    };
    systemd.start("alice").expect("started");
    assert_eq!(
        heard.recv_timeout(Timeout::Answer.duration()),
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
