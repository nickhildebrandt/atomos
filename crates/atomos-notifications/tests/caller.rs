// SPDX-License-Identifier: GPL-3.0-or-later

//! Who sends a notification, told on a bus of the test's own -- atomos's
//! own broker, which hands each sender's pidfd -- and by process files of
//! the test's own, which say what unit a process runs in: an app's own
//! unit is the app, a unit of the session's the host, a unit where apps
//! run that is no app's nobody; another user's process is nobody; and a
//! caller that ended is nobody, whoever holds its number since.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_dbus::connection::{Connection, Credentials};
use atomos_dbus::message::{Kind, Message};
use atomos_error::said;
use atomos_notifications::caller::{self, Caller, Error};
use atomos_testkit::timeout::Timeout;
use atomos_testkit_bus::bus::Bus;

/// How long the bus is waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// The variable that makes this test binary a sender that calls the
/// connection its value names on the bus `ATOMOS_NOTIFICATIONS_BUS`
/// names, and ends once it is answered.
const CHILD: &str = "ATOMOS_NOTIFICATIONS_CALLER_CHILD";

/// The bus the child connects to.
const CHILD_BUS: &str = "ATOMOS_NOTIFICATIONS_BUS";

/// The test that is the child's part.
const CALLING: &str = "a_calling_child_calls_and_ends_once_answered_when_it_is_one";

/// The person's user.
fn own_uid() -> u32 {
    atomos_syscall::process::getuid().as_raw()
}

/// Process files under `directory` that say process `pid` runs in `group`
/// of the person's own service manager: where the caller's are read.
fn running_in(directory: &Path, pid: u32, group: &str) -> PathBuf {
    let uid = own_uid();
    let processes = directory.join("processes");
    let process = processes.join(pid.to_string());
    std::fs::create_dir_all(&process).expect("made");
    std::fs::write(
        process.join("cgroup"),
        format!("0::/user.slice/user-{uid}.slice/user@{uid}.service/{group}\n"),
    )
    .expect("written");
    processes
}

/// The next call `connection` is sent, waited for.
fn next_call(connection: &mut Connection) -> Message {
    loop {
        let message = connection
            .receive(PATIENCE)
            .expect("received")
            .expect("a message in time");
        if message.kind() == Kind::MethodCall {
            return message;
        }
    }
}

/// A call of `Wait` to `destination`.
fn wait_call(destination: &str) -> Message {
    Message::method_call(atomos_namespace::reverse_domain_path!("Test"), "Wait")
        .and_then(|call| call.with_interface(atomos_namespace::name!("Test")))
        .and_then(|call| call.with_destination(destination))
        .expect("a call")
}

/// The child's part: call the connection its variable names, and end once
/// answered.
#[test]
fn a_calling_child_calls_and_ends_once_answered_when_it_is_one() {
    if let (Some(destination), Some(address)) =
        (std::env::var_os(CHILD), std::env::var(CHILD_BUS).ok())
    {
        let destination = destination.to_str().expect("a name in text");
        let mut connection = Connection::open(&address, PATIENCE).expect("connected");
        connection
            .call(&wait_call(destination), PATIENCE)
            .expect("answered");
        std::process::exit(0);
    }
}

/// Verifies: R22.35. Technique: partition -- an app's own unit, an
/// instance and a scope of an app's, a unit of the session's, a terminal's
/// shell, a unit where apps run that is no app's. Oracle: specification
/// -- decision 0227: an app's unit in the apps' slice is that app, every
/// other unit of the person's the host, and what runs where apps run as
/// no app is nobody, never the host.
#[test]
fn a_sender_is_the_app_whose_unit_its_process_runs_in_or_the_host() {
    let bus = Bus::start("notifications-caller");
    let mut daemon = bus.connect();
    let sender = bus.connect();
    let name = sender.unique_name().to_string();
    let pid = std::process::id();
    let terminal = format!(
        "app.slice/app-atomos-console-shell-{}.service",
        "7f".repeat(16)
    );
    for (group, expected) in [
        (
            "app.slice/app-org.gnome.Maps.service",
            Some("org.gnome.Maps"),
        ),
        (
            "app.slice/app-org.gnome.Maps@2.service",
            Some("org.gnome.Maps"),
        ),
        (
            "app.slice/app-org.gnome.Maps-2.scope",
            Some("org.gnome.Maps"),
        ),
        ("session.slice/atomos-clocks-alarms.service", None),
        (terminal.as_str(), None),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let processes = running_in(directory.path(), pid, group);
        let told = caller::of(&mut daemon, &name, own_uid(), &processes, PATIENCE)
            .unwrap_or_else(|error| panic!("{group}: {}", said(&error)));
        let app = expected.map(|id| Caller::App(id.parse().expect("an app's id")));
        assert_eq!(told, app.unwrap_or(Caller::Host), "{group}");
    }
    for group in [
        "app.slice/run-u7.scope",
        "app.slice/app-org.x.slice/run-u7.scope",
        "session.slice/app-org.gnome.Maps.service",
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let processes = running_in(directory.path(), pid, group);
        let told = caller::of(&mut daemon, &name, own_uid(), &processes, PATIENCE);
        assert!(
            matches!(&told, Err(Error::Unrecognised { sender, .. }) if *sender == name),
            "{group}: {told:?}"
        );
    }
}

/// Verifies: R22.35, REQ-PERM-290. Technique: partition -- another user, a sender the
/// bus does not know, a process whose files do not read. Oracle:
/// specification -- decision 0216: the boundary is the user, and a sender
/// that cannot be told is nobody.
#[test]
fn another_user_s_process_or_a_sender_untold_is_nobody() {
    let bus = Bus::start("notifications-caller");
    let mut daemon = bus.connect();
    let sender = bus.connect();
    let name = sender.unique_name().to_string();
    let directory = tempfile::tempdir().expect("a directory");
    let processes = running_in(
        directory.path(),
        std::process::id(),
        "app.slice/app-org.gnome.Maps.service",
    );
    // The test's own process at another person's daemon: refused by the
    // person's-user bound, though its rule admits any process.
    let stranger = caller::of(&mut daemon, &name, own_uid() + 1, &processes, PATIENCE);
    assert!(
        matches!(
            &stranger,
            Err(Error::Unadmitted {
                source: atomos_peer::Refusal::Unserved { rule: 0, .. },
                ..
            })
        ),
        "{stranger:?}"
    );
    assert_eq!(
        stranger.map_err(|error| atomos_error::said(&error)),
        Err(format!(
            "{name} may not notify: the caller rule 0 admits runs as {}, not as the person the \
             service serves",
            atomos_peer::Stranger::of(own_uid())
        ))
    );
    let gone = caller::of(&mut daemon, ":1.4096", own_uid(), &processes, PATIENCE);
    assert!(
        matches!(&gone, Err(Error::Untold { sender, .. }) if sender == ":1.4096"),
        "{gone:?}"
    );
    // What a notification's call is answered by: nobody, and why, said.
    let untold = caller::told(&mut daemon, ":1.4096", own_uid(), &processes, PATIENCE);
    assert!(
        matches!(&untold, Err(Error::Untold { sender, .. }) if sender == ":1.4096"),
        "{untold:?}"
    );
    assert_eq!(
        caller::told(&mut daemon, &name, own_uid(), &processes, PATIENCE)
            .map_err(|error| said(&error)),
        Ok(Caller::App("org.gnome.Maps".parse().expect("an app's id")))
    );
    let unread = caller::of(
        &mut daemon,
        &name,
        own_uid(),
        &directory.path().join("no processes"),
        PATIENCE,
    );
    assert!(
        matches!(&unread, Err(Error::Unplaced { sender, .. }) if *sender == name),
        "{unread:?}"
    );
}

/// Verifies: R22.35. Technique: state transition -- the caller told by the
/// bus while it runs, then ended and waited for, its number free for any
/// other process. Oracle: specification -- decision 0216 as amended on
/// 2026-12-22, point 1: every judgment of a process that ended refuses it;
/// its number, which another may have taken, never names it. The control: the files say the
/// number is app `org.gnome.Maps`'s, as they would of whoever took it.
#[test]
fn a_number_reused_between_the_bus_s_word_and_the_judgment_names_the_caller_alone() {
    let bus = Bus::start("notifications-caller");
    let mut daemon = bus.connect();
    let mut command = atomos_testkit::run::command(std::env::current_exe().expect("this test"));
    let mut child = command
        .args(["--exact", CALLING, "--test-threads=1"])
        .env(CHILD, daemon.unique_name().to_string())
        .env(CHILD_BUS, bus.address())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the child started");
    let asked = next_call(&mut daemon);
    let sender = asked.sender().expect("a sender").to_string();
    // The bus's word, taken while the caller waits for its answer.
    let told: Credentials = daemon.credentials(&sender, PATIENCE).expect("told");
    let answered = Message::method_return(&asked).expect("an answer");
    daemon.send(&answered, PATIENCE).expect("answered");
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Start).expect("waited for"),
        "the child ended"
    );
    assert!(child.wait().expect("waited for").success());
    let directory = tempfile::tempdir().expect("a directory");
    let processes = running_in(
        directory.path(),
        child.id(),
        "app.slice/app-org.gnome.Maps.service",
    );
    let judged = caller::identified(&told, &sender, own_uid(), &processes);
    assert!(
        matches!(
            &judged,
            Err(Error::Unplaced {
                source: atomos_peer::Refusal::Unnamed(atomos_peer::fdinfo::Error::Ended),
                ..
            })
        ),
        "{judged:?}"
    );
}
