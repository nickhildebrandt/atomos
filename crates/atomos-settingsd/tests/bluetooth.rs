// SPDX-License-Identifier: GPL-3.0-or-later

//! Bluetooth hosted by the daemon (decision 0226, roadmap M22.19): served
//! at its socket in the person's runtime directory, answered in the
//! daemon's one loop, and held as locked while the session is locked or
//! not the active one of its seat (Q-594) -- told by logind as the rest of
//! the daemon's state is. The machine's system bus has no BlueZ on it: a
//! call about an adapter is answered `UnknownObject` while the session is
//! the person's, and `Locked` while it is not, which tells the two apart.

mod common;

use std::time::Instant;

use atomos_settingsd::bluetooth::SOCKET;
use atomos_syscall::process::geteuid;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::message::{Call, Reply};
use serde_json::{Value, json};

use common::logind::session_changed;
use common::machine::{BLUETOOTH, Machine, PROCESSES, Setup};

/// The longest message the test's client reads.
const LIMIT: usize = 1 << 20;

/// The laptop, Bluetooth served, the test's process said to run in
/// Settings' unit of the person's manager.
fn served() -> Machine {
    let machine = Machine::serving(Setup {
        bluetooth: true,
        ..Setup::laptop()
    });
    let person = geteuid().as_raw();
    let own = machine
        .directory
        .path()
        .join(PROCESSES)
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&own).expect("the process's directory");
    std::fs::write(
        own.join("cgroup"),
        format!(
            "0::/user.slice/user-{person}.slice/user@{person}.service/app.slice/app-de.ts13.atomos.SystemSettings.service\n"
        ),
    )
    .expect("the process's control group");
    machine
        .journal
        .awaited("serving de.ts13.atomos.Bluetooth at ");
    machine
}

/// `method` of the interface asked with `parameters` on a connection of
/// its own, and its answer.
fn asked(machine: &Machine, method: &str, parameters: Value) -> Reply {
    let mut client = Client::connect(&machine.directory.path().join(BLUETOOTH), LIMIT)
        .expect("a client of the service");
    let Value::Object(parameters) = parameters else {
        panic!("parameters are an object");
    };
    let call = Call {
        method: format!("de.ts13.atomos.Bluetooth.{method}"),
        parameters,
        ..Call::default()
    };
    client
        .send(&call, Vec::new(), Timeout::Answer.duration())
        .expect("sent");
    client
        .receive(Timeout::Answer.duration())
        .expect("answered")
        .reply
}

/// What the daemon says once Bluetooth is held as locked: every call
/// answered after it is answered so.
const HELD_LOCKED: &str =
    "atomos-settingsd: Bluetooth: the session is held as locked: nothing pairs";

/// What the daemon says once Bluetooth is held as unlocked again.
const HELD_UNLOCKED: &str =
    "atomos-settingsd: Bluetooth: the session is held as unlocked: pairing may be asked again";

/// The machine made visible, answered the error named `expected`.
fn visible_answered(machine: &Machine, expected: &str) {
    let reply = asked(
        machine,
        "MakeVisible",
        json!({ "adapter": "/org/bluez/hci0", "seconds": 60 }),
    );
    assert_eq!(reply.error.as_deref(), Some(expected));
}

#[test]
fn the_socket_is_the_daemon_s_own_in_the_person_s_runtime_directory() {
    assert_eq!(SOCKET, "atomos-settingsd/de.ts13.atomos.Bluetooth");
    assert!(BLUETOOTH.ends_with(SOCKET));
}

#[test]
fn bluetooth_is_served_in_the_daemon_s_loop_and_says_bluez_is_not_there() {
    let machine = served();
    let watched = asked(&machine, "Watch", json!({}));
    assert_eq!(watched.error, None);
    assert_eq!(watched.parameters["present"], false);
    assert_eq!(watched.parameters["adapters"], json!([]));
    // Only the person's directory reaches it.
    let directory = machine
        .directory
        .path()
        .join(BLUETOOTH)
        .parent()
        .map(std::path::Path::to_path_buf)
        .expect("its directory");
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(directory)
            .expect("the directory")
            .permissions(),
    );
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn nothing_pairs_while_the_session_is_locked_or_not_the_seat_s_active_one() {
    // Requirement (Q-594): nothing pairs while locked or unoccupied.
    // Technique: state transitions of logind's session -- unlocked,
    // locked, unlocked, inactive, active. Oracle: the interface's answer
    // to making the machine visible, asked once the daemon said it took
    // each change.
    let machine = served();
    visible_answered(&machine, "de.ts13.atomos.Bluetooth.UnknownObject");
    machine
        .logind
        .send(session_changed("LockedHint", true.into()));
    machine.journal.heard(HELD_LOCKED, 1);
    visible_answered(&machine, "de.ts13.atomos.Bluetooth.Locked");
    machine
        .logind
        .send(session_changed("LockedHint", false.into()));
    machine.journal.heard(HELD_UNLOCKED, 1);
    visible_answered(&machine, "de.ts13.atomos.Bluetooth.UnknownObject");
    machine.logind.send(session_changed("Active", false.into()));
    machine.journal.heard(HELD_LOCKED, 2);
    visible_answered(&machine, "de.ts13.atomos.Bluetooth.Locked");
    machine.logind.send(session_changed("Active", true.into()));
    machine.journal.heard(HELD_UNLOCKED, 2);
    visible_answered(&machine, "de.ts13.atomos.Bluetooth.UnknownObject");
}

#[test]
fn a_socket_that_cannot_be_bound_is_said_and_the_rest_is_served() {
    // The runtime directory's place taken by a file: the daemon's own
    // directory cannot be made there.
    let directory = tempfile::Builder::new()
        .prefix("atomos-settingsd-bluetooth-")
        .tempdir()
        .expect("a directory of the test's own");
    let blocked = directory.path().join("runtime");
    std::fs::write(&blocked, b"").expect("a file in the directory's place");
    let mut journal = common::Journal::default();
    let hosted = atomos_settingsd::bluetooth::Hosted::start(
        &atomos_settingsd::bluetooth::Place {
            socket: blocked.join(SOCKET),
            processes: directory.path().join(PROCESSES),
        },
        "unix:path=/nonexistent/system_bus_socket",
        geteuid().as_raw(),
        &mut journal,
    );
    assert!(hosted.is_none());
    assert!(
        journal
            .text()
            .contains("Bluetooth is not served: its socket "),
        "{}",
        journal.text()
    );
    // The socket bound, but no bus to reach BlueZ on.
    let hosted = atomos_settingsd::bluetooth::Hosted::start(
        &atomos_settingsd::bluetooth::Place {
            socket: directory.path().join(SOCKET),
            processes: directory.path().join(PROCESSES),
        },
        "unix:path=/nonexistent/system_bus_socket",
        geteuid().as_raw(),
        &mut journal,
    );
    assert!(hosted.is_none());
    assert!(
        journal
            .text()
            .contains("Bluetooth is not served: BlueZ's bus: "),
        "{}",
        journal.text()
    );
}

#[test]
fn a_caller_whose_unit_cannot_be_read_is_said_and_may_not_pair() {
    // No process of the test's in the processes' place: the caller's unit
    // is not read, which the service notes and the daemon says.
    let directory = tempfile::Builder::new()
        .prefix("atomos-settingsd-bluetooth-")
        .tempdir()
        .expect("a directory of the test's own");
    let bus = common::bus::logind_and_systemd_s_bus();
    let mut journal = common::Journal::default();
    let mut hosted = atomos_settingsd::bluetooth::Hosted::start(
        &atomos_settingsd::bluetooth::Place {
            socket: directory.path().join(SOCKET),
            processes: directory.path().join(PROCESSES),
        },
        bus.address(),
        geteuid().as_raw(),
        &mut journal,
    )
    .expect("served");
    let _caller =
        std::os::unix::net::UnixStream::connect(directory.path().join(SOCKET)).expect("connected");
    hosted.serve(Instant::now(), &mut journal);
    assert!(
        journal
            .text()
            .contains("Bluetooth: a caller's unit could not be read, and it may not pair: "),
        "{}",
        journal.text()
    );
}

#[test]
fn a_round_whose_client_failed_is_said_and_the_next_rests() {
    // The bus BlueZ is asked on gone: the round fails, is said, and the
    // rounds rest -- nothing waited on, the wait no longer than the rest,
    // and a round asked meanwhile not made.
    let directory = tempfile::Builder::new()
        .prefix("atomos-settingsd-bluetooth-")
        .tempdir()
        .expect("a directory of the test's own");
    let mut bus = common::bus::logind_and_systemd_s_bus();
    let mut journal = common::Journal::default();
    let mut hosted = atomos_settingsd::bluetooth::Hosted::start(
        &atomos_settingsd::bluetooth::Place {
            socket: directory.path().join(SOCKET),
            processes: directory.path().join(PROCESSES),
        },
        bus.address(),
        geteuid().as_raw(),
        &mut journal,
    )
    .expect("served");
    // What BlueZ holds, read as the client opened, is a round ready, which
    // the client's watch alone says -- no bound of the wait says it again,
    // and nothing is due by the clock; once made, the watch holds nothing.
    let now = Instant::now();
    assert_eq!(
        hosted
            .watched()
            .map(|(client, served)| (client.held(), served.len())),
        Some((true, 1))
    );
    assert_eq!(hosted.longest(now), None);
    hosted.serve(now, &mut journal);
    assert_eq!(hosted.longest(now), None);
    assert_eq!(
        hosted
            .watched()
            .map(|(client, served)| (client.held(), served.len())),
        Some((false, 1))
    );
    bus.stop();
    hosted.serve(now, &mut journal);
    assert!(journal.text().contains("Bluetooth: "), "{}", journal.text());
    assert!(hosted.watched().is_none());
    assert_eq!(hosted.longest(now), Some(atomos_settingsd::bluetooth::REST));
    let said = journal.text();
    hosted.serve(now, &mut journal);
    assert_eq!(journal.text(), said, "a resting round is no round");
    // Locked with nothing to withdraw: the hold said, and no failure.
    hosted.lock(true, &mut journal);
    assert_eq!(journal.text(), format!("{said}<6>{HELD_LOCKED}\n"));
    // A daemon started again finds the socket the one before left, and
    // takes its place.
    let again = common::bus::logind_and_systemd_s_bus();
    let place = atomos_settingsd::bluetooth::Place {
        socket: directory.path().join(SOCKET),
        processes: directory.path().join(PROCESSES),
    };
    drop(hosted);
    assert!(
        atomos_settingsd::bluetooth::Hosted::start(
            &place,
            again.address(),
            geteuid().as_raw(),
            &mut journal
        )
        .is_some(),
        "{}",
        journal.text()
    );
}
