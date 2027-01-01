// SPDX-License-Identifier: GPL-3.0-or-later

//! Bluetooth hosted by the daemon (decision 0226, roadmap M22.19): served
//! at its socket in the person's runtime directory, answered in the
//! daemon's one loop, and held as locked while the session is locked or
//! not the active one of its seat (Q-594) -- told by logind as the rest of
//! the daemon's state is. The machine's system bus has no BlueZ on it: a
//! call about an adapter is answered `UnknownObject` while the session is
//! the person's, and `Locked` while it is not, which tells the two apart.

mod common;

use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_journal::message::settingsd::{
    SETTINGSD_BLUETOOTH_CALLER_UNPLACED, SETTINGSD_BLUETOOTH_NOT_SERVED,
    SETTINGSD_BLUETOOTH_PAIRING_ALLOWED, SETTINGSD_BLUETOOTH_PAIRING_WITHHELD,
    SETTINGSD_BLUETOOTH_ROUND_FAILED, SETTINGSD_BLUETOOTH_SERVED, SETTINGSD_INHIBITORS_CHANGED,
    SETTINGSD_LOCK_UNKNOWN,
};
use atomos_json::{Value, json};
use atomos_settingsd::bluetooth::SOCKET;
use atomos_syscall::process::geteuid;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::message::{Call, Reply};

use common::logind::session_changed;
use common::machine::{BLUETOOTH, Holder, Machine, PROCESSES, Setup};

/// The longest message the test's client reads.
const LIMIT: usize = 1 << 20;

/// The laptop, Bluetooth served, the test's process said to run in
/// Settings' unit of the person's manager.
fn served() -> Machine {
    served_with(Holder::Leader)
}

/// [`served`], the compositor's name held as `lock` says.
fn served_with(lock: Holder) -> Machine {
    let machine = Machine::serving(Setup {
        bluetooth: true,
        lock,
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
    machine.journal.awaited(
        &SETTINGSD_BLUETOOTH_SERVED,
        "de.ts13.atomos.Bluetooth on its socket",
    );
    machine
}

/// `method` of the interface asked with `parameters` on a connection of
/// its own, and its answer.
fn asked(machine: &Machine, method: &str, parameters: Value) -> Reply {
    let mut client = Client::connect(
        &machine.directory.path().join(BLUETOOTH),
        LIMIT,
        Timeout::Answer.duration(),
    )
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
    // Technique: state transitions of the session -- unlocked, locked,
    // unlocked, as the compositor says; inactive, active, as logind does. Oracle: the interface's answer
    // to making the machine visible, asked once the daemon said it took
    // each change.
    let machine = served();
    visible_answered(&machine, "de.ts13.atomos.Bluetooth.UnknownObject");
    machine.lock_said(true);
    machine
        .journal
        .heard(&SETTINGSD_BLUETOOTH_PAIRING_WITHHELD, "", 1);
    visible_answered(&machine, "de.ts13.atomos.Bluetooth.Locked");
    machine.lock_said(false);
    machine
        .journal
        .heard(&SETTINGSD_BLUETOOTH_PAIRING_ALLOWED, "", 1);
    visible_answered(&machine, "de.ts13.atomos.Bluetooth.UnknownObject");
    machine.logind.send(session_changed("Active", false.into()));
    machine
        .journal
        .heard(&SETTINGSD_BLUETOOTH_PAIRING_WITHHELD, "", 2);
    visible_answered(&machine, "de.ts13.atomos.Bluetooth.Locked");
    machine.logind.send(session_changed("Active", true.into()));
    machine
        .journal
        .heard(&SETTINGSD_BLUETOOTH_PAIRING_ALLOWED, "", 2);
    visible_answered(&machine, "de.ts13.atomos.Bluetooth.UnknownObject");
}

/// Verifies: REQ-LOGIN-191. Technique: state-transition (locked, the
/// hint said false). Oracle: D-20261230-1224-2 -- logind's `LockedHint` is
/// an output only, which the session's owner sets without polkit.
///
/// Breaker: the hint read as the lock, which pairs.
#[test]
fn a_hint_set_false_at_a_locked_session_pairs_nothing() {
    let machine = served();
    machine.lock_said(true);
    machine
        .journal
        .heard(&SETTINGSD_BLUETOOTH_PAIRING_WITHHELD, "", 1);
    // A process of the person's says unlocked through logind; the
    // inhibitors' change after it shows the daemon read past it.
    machine
        .logind
        .send(session_changed("LockedHint", false.into()));
    machine.inhibit(&[("sleep", 0)]);
    machine
        .journal
        .awaited(&SETTINGSD_INHIBITORS_CHANGED, "idle false, sleep true");
    visible_answered(&machine, "de.ts13.atomos.Bluetooth.Locked");
}

/// Verifies: REQ-LOGIN-191. Technique: partition of the compositor's
/// name's holder (a member of the session's scope; a unit of the person's
/// own manager; nobody). Oracle: archreview-r145 R145-1 (3) -- the reader
/// judges by the session's leader alone.
///
/// Breaker: the holder judged by `Role::Member`, or by `PersonUnit`, which
/// admits it and pairs.
#[test]
fn a_lock_said_by_anybody_but_the_session_s_leader_holds_bluetooth_locked() {
    for (holder, why) in [
        (
            Holder::Member,
            "its holder is a process of the session, not its leader",
        ),
        (
            Holder::PersonUnit,
            "its holder is no process of the person's desktop session",
        ),
        (Holder::Absent, "nobody holds de.ts13.atomos.Compositor"),
    ] {
        let machine = served_with(holder);
        machine.journal.awaited(&SETTINGSD_LOCK_UNKNOWN, why);
        visible_answered(&machine, "de.ts13.atomos.Bluetooth.Locked");
    }
}

#[test]
fn a_socket_that_cannot_be_bound_is_said_and_the_rest_is_served() {
    // The runtime directory's place taken by a file: the daemon's own
    // directory cannot be made there. The kit's directory (§5d rule 31),
    // whose path is short wherever it lies, as the socket's.
    let directory = atomos_testkit::shallow::directory("settingsd-bluetooth")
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
    assert_eq!(
        journal.count(
            &SETTINGSD_BLUETOOTH_NOT_SERVED,
            "Bluetooth is not served: its socket "
        ),
        1,
        "{:?}",
        journal.said()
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
    assert_eq!(
        journal.count(
            &SETTINGSD_BLUETOOTH_NOT_SERVED,
            "Bluetooth is not served: BlueZ's bus: "
        ),
        1,
        "{:?}",
        journal.said()
    );
}

#[test]
fn a_caller_whose_unit_cannot_be_read_is_said_and_may_not_pair() {
    // No process of the test's in the processes' place: the caller's unit
    // is not read, which the service notes and the daemon says.
    let directory = atomos_testkit::shallow::directory("settingsd-bluetooth")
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
    let unplaced = journal.said();
    assert!(
        unplaced
            .of(&SETTINGSD_BLUETOOTH_CALLER_UNPLACED)
            .iter()
            .any(|entry| entry.priority == Priority::Notice
                && entry.text.starts_with(
                    "Bluetooth: a caller's unit could not be read, and it may not pair: "
                )),
        "{unplaced:?}"
    );
}

#[test]
fn a_round_whose_client_failed_is_said_and_the_next_rests() {
    // The bus BlueZ is asked on gone: the round fails, is said, and the
    // rounds rest -- nothing waited on, the wait no longer than the rest,
    // and a round asked meanwhile not made.
    let directory = atomos_testkit::shallow::directory("settingsd-bluetooth")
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
    // What BlueZ holds, read as the client opened, is a round ready; once
    // made, nothing is due.
    let now = Instant::now();
    assert_eq!(hosted.longest(now), Some(Duration::ZERO));
    hosted.serve(now, &mut journal);
    assert_eq!(hosted.longest(now), None);
    assert_eq!(hosted.watched().len(), 2);
    bus.stop();
    hosted.serve(now, &mut journal);
    let failed = journal.said();
    assert_eq!(
        failed
            .of(&SETTINGSD_BLUETOOTH_ROUND_FAILED)
            .iter()
            .map(|entry| entry.priority)
            .collect::<Vec<_>>(),
        [Priority::Warning],
        "{failed:?}"
    );
    assert!(hosted.watched().is_empty());
    assert_eq!(hosted.longest(now), Some(atomos_settingsd::bluetooth::REST));
    hosted.serve(now, &mut journal);
    assert_eq!(journal.said(), failed, "a resting round is no round");
    // Locked with nothing to withdraw: the hold said, and no failure.
    hosted.lock(true, &mut journal);
    let held = journal.said();
    assert_eq!(held.entries[..failed.entries.len()], failed.entries[..]);
    assert_eq!(
        held.said()[failed.entries.len()..],
        ["settingsd-bluetooth-pairing-withheld"]
    );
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
        "{:?}",
        journal.said()
    );
}
