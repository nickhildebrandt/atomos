// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-notifications` as a program, on a bus of the test's own --
//! atomos's own broker as a person's session bus (`atomos_testkit::bus`),
//! which activates nothing -- and a state
//! directory of the test's own: it serves, keeps what it holds across a
//! restart, writes a burst within a second and twice at the most, writes
//! what waits before `SIGTERM` ends it, answers and signals the owner of
//! the shell's name alone and follows that name's owner, serves its three
//! objects from their interfaces' descriptions, ends with its bus
//! and when a name of its own is another's, says why it cannot start, says
//! its version, and links Debian's C library alone.
//!
//! The daemon tells a notification's sender by its group under the
//! machine's `/proc`, and the sender is the test's own process: so the
//! target's `main` is `atomos_testkit::peers::run_rooted`, which gives the
//! process a control group namespace of its own, and the daemon reads the
//! test at its root -- outside every person's service manager, the host
//! -- wherever the test's runner placed it. Where the runner stands is no
//! premise of a test: a scope `systemd-run --user --scope` makes in
//! `app.slice`, as the flakes stage starts its job, is no app's, and its
//! process is rightly refused (decision 0227).

mod common;

use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Child, ExitCode, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::description::{Method, Object};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{self, Flags, Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH, INTROSPECTABLE, PEER, PROPERTIES};
use atomos_dbus::value::{Array, Value};
use atomos_journal::Priority;
use atomos_journal::message::notifications::{
    NOTIFICATIONS_NOT_SERVED, NOTIFICATIONS_RECORD_NOT_READ, NOTIFICATIONS_RECORD_NOT_WRITTEN,
    NOTIFICATIONS_RECORD_WRITTEN_AGAIN, NOTIFICATIONS_SERVING, NOTIFICATIONS_STOPPING,
};
use atomos_namespace::ReverseDomainName;
use atomos_notifications::pacing::TURN;
use atomos_notifications::store::PER_APP;
use atomos_notifications_interface::freedesktop::{
    self, NAME as FREEDESKTOP, Notify, PATH as FREEDESKTOP_PATH,
};
use atomos_notifications_interface::gtk;
use atomos_notifications_interface::shell::{self, NAME as INTERFACE, SHELL, Shown, State};
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::bus::Bus;
use atomos_testkit::namespaces::Test;
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;

use common::TOKEN;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-notifications");

fn main() -> ExitCode {
    atomos_testkit::peers::run_rooted(TESTS)
}

/// This target's tests, each named as its function is.
const TESTS: &[Test] = &[
    Test {
        name: "it_serves_and_keeps_what_it_holds_across_a_restart",
        body: it_serves_and_keeps_what_it_holds_across_a_restart,
    },
    Test {
        name: "a_burst_is_written_whole_without_a_stop",
        body: a_burst_is_written_whole_without_a_stop,
    },
    Test {
        name: "sigterm_right_after_a_burst_leaves_every_notification_on_disk",
        body: sigterm_right_after_a_burst_leaves_every_notification_on_disk,
    },
    Test {
        name: "the_shell_s_name_owner_alone_is_answered_and_signalled",
        body: the_shell_s_name_owner_alone_is_answered_and_signalled,
    },
    Test {
        name: "a_stranger_s_word_that_it_owns_the_shell_s_name_makes_it_no_shell",
        body: a_stranger_s_word_that_it_owns_the_shell_s_name_makes_it_no_shell,
    },
    Test {
        name: "its_objects_are_served_from_their_interfaces_descriptions",
        body: its_objects_are_served_from_their_interfaces_descriptions,
    },
    Test {
        name: "its_peer_answers_ping_and_keeps_the_machine_s_identity",
        body: its_peer_answers_ping_and_keeps_the_machine_s_identity,
    },
    Test {
        name: "the_sender_hears_the_token_of_the_person_s_act_right_before_the_action",
        body: the_sender_hears_the_token_of_the_person_s_act_right_before_the_action,
    },
    Test {
        name: "a_record_it_cannot_read_is_said_and_it_starts_empty",
        body: a_record_it_cannot_read_is_said_and_it_starts_empty,
    },
    Test {
        name: "a_record_it_cannot_write_is_said_and_it_serves_on",
        body: a_record_it_cannot_write_is_said_and_it_serves_on,
    },
    Test {
        name: "a_record_it_cannot_write_is_tried_once_more_as_it_stops",
        body: a_record_it_cannot_write_is_tried_once_more_as_it_stops,
    },
    Test {
        name: "a_flood_of_calls_holds_back_neither_a_stop_nor_its_write",
        body: a_flood_of_calls_holds_back_neither_a_stop_nor_its_write,
    },
    Test {
        name: "another_owner_of_its_name_ends_it",
        body: another_owner_of_its_name_ends_it,
    },
    Test {
        name: "without_a_bus_or_a_place_for_its_state_it_says_why_and_ends",
        body: without_a_bus_or_a_place_for_its_state_it_says_why_and_ends,
    },
    Test {
        name: "a_relative_state_home_is_ignored_for_the_one_in_the_home",
        body: a_relative_state_home_is_ignored_for_the_one_in_the_home,
    },
    Test {
        name: "the_program_answers_its_command_line_as_its_tree_says",
        body: the_program_answers_its_command_line_as_its_tree_says,
    },
    Test {
        name: "it_links_debian_s_c_library_alone",
        body: it_links_debian_s_c_library_alone,
    },
];

/// How long the bus, the daemon and each answer are waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// Holds `line`, which the daemon said on its standard error, an entry of
/// `message` at `priority` -- `<6>[notifications-serving] ` and its text, as
/// the journal writes that entry on a stream: how its entries are read, by
/// their identity, never by their prose (decision 0256); what it says after.
#[track_caller]
fn said_as(line: &str, priority: Priority, message: &'static atomos_catalogue::Entry) -> String {
    line.split_once("] ")
        .map(|(_, text)| text)
        .filter(|text| {
            atomos_journal::entry::Entry::new(priority, message, text).text() == format!("{line}\n")
        })
        .unwrap_or_else(|| panic!("no entry of {} at {}: {line}", message.id, priority.word()))
        .to_owned()
}

/// Holds `line` the daemon's word that it serves `count` notifications
/// from its record, named by its role, never by its path below the
/// person's home (REQ-SEC-250, CONTRIBUTING §12d).
#[track_caller]
fn serving(line: &str, count: usize) {
    assert_eq!(
        said_as(line, Priority::Info, &NOTIFICATIONS_SERVING),
        format!("serving {count} notification(s) from the notifications' record")
    );
}

/// Holds `line` the daemon's word that it stops, as `signal` asked.
#[track_caller]
fn stopping(line: &str, signal: &str) {
    let said = said_as(line, Priority::Notice, &NOTIFICATIONS_STOPPING);
    assert!(said.contains(signal), "{line}");
}

/// Holds `line` the daemon's end as its bus goes away: the bus's error.
#[track_caller]
fn bus_gone(line: &str) {
    assert_eq!(
        said_as(line, Priority::Error, &NOTIFICATIONS_NOT_SERVED),
        "the bus closed the connection"
    );
}

/// A connection to `bus` that owns the shell's name, as the shell's does.
fn the_shell(bus: &Bus) -> Connection {
    let mut shell = bus.connect();
    assert_eq!(shell.request_name(SHELL, 4, PATIENCE).expect("the name"), 1);
    shell
}

/// The daemon, serving once this returns, and the line it said so with.
struct Daemon {
    child: Child,
    said: mpsc::Receiver<String>,
}

impl Daemon {
    fn start(bus: &Bus, state: &Path) -> (Self, String) {
        Self::start_at_home(bus, state, None)
    }

    /// [`Daemon::start`], with `HOME` set to `home` where one is given.
    fn start_at_home(bus: &Bus, state: &Path, home: Option<&Path>) -> (Self, String) {
        // The test's environment, so a measured run's profile is written
        // where it is read; the variables the daemon reads, its own.
        let mut command = atomos_testkit::run::command(PROGRAM);
        if let Some(home) = home {
            command.env("HOME", home);
        }
        let mut child = command
            .env(atomos_testkit::bus::SESSION_BUS, bus.address())
            .env("XDG_STATE_HOME", state)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("the daemon: {}", atomos_error::said(&error)));
        let stderr = child.stderr.take().expect("its standard error");
        let (sender, said) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut daemon = Self { child, said };
        let line = daemon.line();
        (daemon, line)
    }

    fn line(&mut self) -> String {
        self.said
            .recv_timeout(PATIENCE)
            .expect("the daemon says a line")
    }

    /// Sends it `SIGTERM`, as systemd stops it: whether it ended with
    /// success, and its last line.
    fn stop(mut self) -> (bool, String) {
        let pid = Pid::from_raw(i32::try_from(self.child.id()).expect("a pid")).expect("a pid");
        kill_process(pid, Signal::TERM).expect("SIGTERM sent");
        assert!(
            run::ended(&self.child, Timeout::Answer).expect("waited for"),
            "the daemon outlived SIGTERM"
        );
        let status = self.child.wait().expect("its status");
        (status.success(), self.line())
    }

    /// Ends its bus, and with it the daemon: its last line. A call
    /// answered first, so that the daemon has sent what earlier calls made
    /// -- the shell's signals after a reply among them -- and the bus goes
    /// while it waits, not while it writes.
    fn end(mut self, bus: Bus) -> String {
        let mut last = bus.connect();
        let _ = call(
            &mut last,
            FREEDESKTOP_PATH,
            FREEDESKTOP,
            "GetCapabilities",
            Vec::new(),
        );
        drop(last);
        drop(bus);
        assert!(
            run::ended(&self.child, Timeout::Answer).expect("waited for"),
            "the daemon outlived its bus"
        );
        let status = self.child.wait().expect("its status");
        assert!(!status.success(), "{status:?}");
        self.line()
    }
}

/// A daemon a failed test leaves is not left running.
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `member` of `interface` at `path` called on the daemon: its answer.
fn asked(
    bus: &mut Connection,
    path: &str,
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
) -> Result<Message, connection::Error> {
    asked_at(bus, interface, (path, interface), member, body)
}

/// `member` of `interface` at `path` called on the daemon by its name
/// `name`: its answer.
fn asked_at(
    bus: &mut Connection,
    name: ReverseDomainName,
    (path, interface): (&str, ReverseDomainName),
    member: &str,
    body: Vec<Value>,
) -> Result<Message, connection::Error> {
    let message = Message::method_call(path, member)
        .and_then(|message| message.with_interface(interface))
        .and_then(|message| message.with_destination(name.word()))
        .and_then(|message| message.with_body(body))
        .expect("a call");
    bus.call(&message, PATIENCE)
}

fn call(
    bus: &mut Connection,
    path: &str,
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
) -> Vec<Value> {
    let reply = asked(bus, path, interface, member, body)
        .unwrap_or_else(|error| panic!("{member}: {}", atomos_error::said(&error)));
    reply.body().expect("a body").to_vec()
}

/// The call `made`, as atomos-notifications-interface writes it, sent to
/// the daemon: its answer.
fn sent(
    bus: &mut Connection,
    made: Result<Message, message::Error>,
) -> Result<Message, connection::Error> {
    let made = made.unwrap_or_else(|error| panic!("a call: {}", atomos_error::said(&error)));
    bus.call(&made, PATIENCE)
}

/// [`sent`], answered.
fn answer(bus: &mut Connection, made: Result<Message, message::Error>) -> Message {
    sent(bus, made).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The name of the error `method` of the shell's interface is refused
/// with, called from `bus`.
fn refused(bus: &mut Connection, method: &Method) -> String {
    match sent(bus, shell::call(method, Vec::new())) {
        Err(connection::Error::Refused { name, .. }) => name,
        other => panic!("{} was not refused: {other:?}", method.name()),
    }
}

/// How many notifications the record at `path` holds, none where there is
/// no record.
fn recorded(path: &Path) -> usize {
    std::fs::read_to_string(path).map_or(0, |kept| kept.matches("\nn\t").count())
}

/// Waits until the record at `path` holds `count` notifications, within
/// [`PATIENCE`]: its directory made by the daemon's first write, and the
/// record read again each time the one watch of the file system tells a
/// change in its directory, a write renaming it into place among them.
fn on_disk(path: &Path, count: usize) {
    let directory = path.parent().expect("the record's directory");
    assert!(
        atomos_testkit::watched::made(directory, PATIENCE),
        "the record's directory {} was never made",
        directory.display()
    );
    assert!(
        atomos_testkit::watched::until(directory, PATIENCE, || { recorded(path) == count }),
        "the record holds {} notification(s), not {count}",
        recorded(path)
    );
}

/// A `Notify` of `summary`, as the mail application sends it: no actions,
/// no hints, and the time it shows left to the daemon.
fn notification(summary: &str) -> Notify {
    Notify {
        app_name: "Mail".to_owned(),
        app_icon: "mail-unread".to_owned(),
        summary: summary.to_owned(),
        body: "From <b>Ada</b>".to_owned(),
        ..Notify::default()
    }
}

/// `notice` sent to the daemon: the number it answers it is shown by.
fn shown_as(bus: &mut Connection, notice: &Notify) -> u32 {
    freedesktop::notified(&answer(bus, notice.call()))
        .unwrap_or_else(|error| panic!("Notify: {}", atomos_error::said(&error)))
}

fn notify(bus: &mut Connection, summary: &str) -> u32 {
    shown_as(bus, &notification(summary))
}

/// The notifications the daemon lists to the shell.
fn listed(bus: &mut Connection) -> Vec<Shown> {
    shell::read_list(&answer(bus, shell::call(&shell::LIST, Vec::new())))
        .unwrap_or_else(|error| panic!("List: {}", atomos_error::said(&error)))
}

/// The summaries the daemon lists.
fn summaries(bus: &mut Connection) -> Vec<String> {
    listed(bus).into_iter().map(|shown| shown.summary).collect()
}

/// Do Not Disturb and the unread count, as the daemon answers the shell.
fn shell_state(bus: &mut Connection) -> State {
    let told = answer(bus, shell::call(&shell::STATE, Vec::new()));
    let values = told
        .returned("bu")
        .unwrap_or_else(|error| panic!("State: {}", atomos_error::said(&error)));
    State::read(values).unwrap_or_else(|error| panic!("State: {}", atomos_error::said(&error)))
}

fn it_serves_and_keeps_what_it_holds_across_a_restart() {
    let state = tempfile::tempdir().expect("a state directory");
    let record = state.path().join("atomos/notifications");
    let bus = Bus::start("notifications");
    let (daemon, line) = Daemon::start(&bus, state.path());
    serving(&line, 0);
    let mut client = bus.connect();
    let mut shell = the_shell(&bus);
    assert_eq!(notify(&mut client, "First"), 1);
    assert_eq!(notify(&mut client, "Second"), 2);
    // Listed by the numbers they were shown by, in the order they came.
    assert_eq!(
        listed(&mut shell)
            .iter()
            .map(|shown| (shown.id, shown.summary.as_str()))
            .collect::<Vec<_>>(),
        [(1, "First"), (2, "Second")]
    );
    assert_eq!(
        shell_state(&mut shell),
        State {
            do_not_disturb: false,
            unread: 2
        }
    );
    // Both on disk within a second.
    on_disk(&record, 2);
    bus_gone(&daemon.end(bus));
    let bus = Bus::start("notifications");
    let (daemon, line) = Daemon::start(&bus, state.path());
    serving(&line, 2);
    let mut client = bus.connect();
    let mut shell = the_shell(&bus);
    assert_eq!(summaries(&mut shell), ["First", "Second"]);
    // The first change written at once, the next waiting for its second
    // -- and written as the bus goes.
    assert_eq!(notify(&mut client, "Third"), 3);
    assert_eq!(notify(&mut client, "Fourth"), 4);
    bus_gone(&daemon.end(bus));
    assert_eq!(recorded(&record), 4);
}

fn a_burst_is_written_whole_without_a_stop() {
    let state = tempfile::tempdir().expect("a state directory");
    let record = state.path().join("atomos/notifications");
    let bus = Bus::start("notifications");
    let (daemon, _) = Daemon::start(&bus, state.path());
    let mut client = bus.connect();
    // As many as one application may keep.
    let count = u32::try_from(PER_APP).expect("a count");
    for index in 1..=count {
        assert_eq!(notify(&mut client, &format!("Burst {index}")), index);
    }
    // Written whole without a stop to make it: within a second of the
    // last change, as the pacer's own tests hold it, and waited for here
    // as long as the bus is.
    on_disk(&record, PER_APP);
    bus_gone(&daemon.end(bus));
}

fn sigterm_right_after_a_burst_leaves_every_notification_on_disk() {
    let state = tempfile::tempdir().expect("a state directory");
    let record = state.path().join("atomos/notifications");
    let bus = Bus::start("notifications");
    let (daemon, _) = Daemon::start(&bus, state.path());
    let mut client = bus.connect();
    for index in 1..=20 {
        assert_eq!(notify(&mut client, &format!("Burst {index}")), index);
    }
    // The first written at once, the rest waiting for their second.
    let (succeeded, said) = daemon.stop();
    assert!(succeeded, "{said}");
    stopping(&said, "SIGTERM");
    assert_eq!(recorded(&record), 20);
    let (daemon, line) = Daemon::start(&bus, state.path());
    serving(&line, 20);
    let mut shell = the_shell(&bus);
    assert_eq!(summaries(&mut shell).len(), 20);
    bus_gone(&daemon.end(bus));
}

/// The members of the shell's interface's signals that came to `bus`,
/// without waiting for more.
fn shell_signals(bus: &mut Connection) -> Vec<String> {
    let mut members = Vec::new();
    while let Some(message) = bus.receive(Duration::ZERO).expect("received") {
        if message.kind() == Kind::Signal
            && message
                .interface()
                .is_some_and(|interface| *interface == INTERFACE)
        {
            members.extend(message.member().map(ToString::to_string));
        }
    }
    members
}

fn the_shell_s_name_owner_alone_is_answered_and_signalled() {
    let state = tempfile::tempdir().expect("a state directory");
    let bus = Bus::start("notifications");
    let mut first = the_shell(&bus);
    let (daemon, _) = Daemon::start(&bus, state.path());
    let mut client = bus.connect();
    // A bystander that asks for the shell's signals, without eavesdropping.
    let mut bystander = bus.connect();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface(INTERFACE.word())
        .expect("an interface");
    bystander
        .add_match(&rule, PATIENCE)
        .expect("the rule added");
    assert_eq!(notify(&mut client, "First"), 1);
    // Its call is answered after the signals the notification sent: any
    // that were broadcast came before the answer.
    let _ = call(
        &mut bystander,
        FREEDESKTOP_PATH,
        FREEDESKTOP,
        "GetCapabilities",
        Vec::new(),
    );
    assert_eq!(shell_signals(&mut bystander), Vec::<String>::new());
    assert_eq!(
        refused(&mut bystander, &shell::LIST),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    let _ = shell_state(&mut first);
    assert_eq!(shell_signals(&mut first), ["Added", "StateChanged"]);
    // The name changes hands: the next owner is answered and signalled,
    // the last no more.
    let release = Message::method_call(BUS_PATH, "ReleaseName")
        .and_then(|message| message.with_interface(BUS))
        .and_then(|message| message.with_destination(BUS.word()))
        .and_then(|message| message.with_body(vec![SHELL.word().into()]))
        .expect("a call");
    let _ = first.call(&release, PATIENCE).expect("released");
    assert_eq!(
        refused(&mut first, &shell::LIST),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    let mut second = the_shell(&bus);
    assert_eq!(summaries(&mut second), ["First"]);
    assert_eq!(notify(&mut client, "Second"), 2);
    let _ = shell_state(&mut second);
    assert_eq!(shell_signals(&mut second), ["Added", "StateChanged"]);
    let _ = call(
        &mut first,
        FREEDESKTOP_PATH,
        FREEDESKTOP,
        "GetCapabilities",
        Vec::new(),
    );
    assert_eq!(shell_signals(&mut first), Vec::<String>::new());
    // Its owner gone with its connection: nobody is signalled.
    drop(second);
    assert_eq!(
        refused(&mut first, &shell::LIST),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    assert_eq!(notify(&mut client, "Third"), 3);
    let _ = call(
        &mut bystander,
        FREEDESKTOP_PATH,
        FREEDESKTOP,
        "GetCapabilities",
        Vec::new(),
    );
    assert_eq!(shell_signals(&mut bystander), Vec::<String>::new());
    bus_gone(&daemon.end(bus));
}

/// Verifies: REQ-BUS-1, REQ-BUS-2. Technique: scenario. Oracle: specification.
///
/// A stranger saying, as the bus would, that it owns the shell's name --
/// broadcast, and to the daemon alone -- makes nobody the shell: the shell's
/// interface refuses it and answers the true owner still.
fn a_stranger_s_word_that_it_owns_the_shell_s_name_makes_it_no_shell() {
    let state = tempfile::tempdir().expect("a state directory");
    let bus = Bus::start("notifications");
    let mut shell = the_shell(&bus);
    let (daemon, _) = Daemon::start(&bus, state.path());
    let mut stranger = bus.connect();
    let forged = || {
        Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
            .and_then(|signal| {
                signal.with_body(vec![
                    SHELL.word().into(),
                    shell.unique_name().as_ref().into(),
                    stranger.unique_name().as_ref().into(),
                ])
            })
            .expect("a signal")
    };
    for signal in [
        forged(),
        forged()
            .with_destination(FREEDESKTOP.word())
            .expect("addressed"),
    ] {
        stranger.send(&signal, PATIENCE).expect("sent");
    }
    // Its call comes after its signals: by then the daemon has read them.
    assert_eq!(
        refused(&mut stranger, &shell::LIST),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    assert_eq!(summaries(&mut shell), Vec::<String>::new());
    bus_gone(&daemon.end(bus));
}

/// Verifies: REQ-BUS-163, R21.2. Technique: example -- each object, asked
/// by a connection that does not own the shell's name. Oracle:
/// specification -- the interfaces' descriptions of
/// atomos-notifications-interface, answered as the D-Bus Specification
/// 0.43's standard interfaces answer them.
///
/// Each of the daemon's three objects answers `Introspect` with exactly
/// the document of its interface's description, the shell's to any
/// connection, and `Properties.GetAll` of the shell's interface with an
/// empty dictionary; the shell's methods are still refused to every
/// connection but the shell's, and a method no description has is refused
/// as none, without a word of what was sent.
fn its_objects_are_served_from_their_interfaces_descriptions() {
    let state = tempfile::tempdir().expect("a state directory");
    let bus = Bus::start("notifications");
    let _shell = the_shell(&bus);
    let (daemon, _) = Daemon::start(&bus, state.path());
    let mut stranger = bus.connect();
    let mut answered = |name: ReverseDomainName,
                        path: &'static str,
                        interface: ReverseDomainName,
                        member: &'static str,
                        body: Vec<Value>| {
        asked_at(&mut stranger, name, (path, interface), member, body)
            .unwrap_or_else(|error| panic!("{member}: {}", atomos_error::said(&error)))
            .body()
            .expect("a body")
            .to_vec()
    };
    for (name, path, described) in [
        (
            freedesktop::NAME,
            freedesktop::PATH,
            &freedesktop::DESCRIBED,
        ),
        (gtk::NAME, gtk::PATH, &gtk::DESCRIBED),
        (shell::NAME, shell::PATH, &shell::DESCRIBED),
    ] {
        let object = Object::new(&[described])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            answered(name, path, INTROSPECTABLE, "Introspect", Vec::new()),
            [Value::from(object.document())],
            "{path}"
        );
    }
    assert_eq!(
        answered(
            shell::NAME,
            shell::PATH,
            PROPERTIES,
            "GetAll",
            vec![shell::NAME.word().into()]
        ),
        [Value::Array(Array::variant_dictionary(Vec::new()))]
    );
    assert_eq!(
        refused(&mut stranger, &shell::LIST),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    match asked(
        &mut stranger,
        FREEDESKTOP_PATH,
        FREEDESKTOP,
        "Forged",
        Vec::new(),
    ) {
        Err(connection::Error::Refused { name, text }) => {
            assert_eq!(name, "org.freedesktop.DBus.Error.UnknownMethod");
            assert!(!text.contains("Forged"), "{text}");
        }
        Err(error) => panic!("Forged: {}", atomos_error::said(&error)),
        Ok(_) => panic!("Forged was answered"),
    }
    bus_gone(&daemon.end(bus));
}

/// Verifies: REQ-BUS-162. Technique: example -- each method of `Peer`,
/// asked at the specification's object by a connection that does not own
/// the shell's name, as an app asks. Oracle: specification -- the D-Bus
/// Specification 0.43's `org.freedesktop.DBus.Peer`, and decision 0150 as
/// amended 2026-12-30: a program that keeps the machine's identity answers
/// `GetMachineId` as no method.
///
/// `Ping` is returned, empty; `GetMachineId` is refused `UnknownMethod`, so
/// that an app whose sandbox hides `/etc/machine-id` learns it by no call
/// to the notifications (roadmap M22.3).
fn its_peer_answers_ping_and_keeps_the_machine_s_identity() {
    let state = tempfile::tempdir()
        .unwrap_or_else(|error| panic!("a state directory: {}", atomos_error::said(&error)));
    let bus = Bus::start("notifications");
    let (daemon, _) = Daemon::start(&bus, state.path());
    let mut app = bus.connect();
    let mut peer = |member: &str| {
        asked_at(
            &mut app,
            FREEDESKTOP,
            (FREEDESKTOP_PATH, PEER),
            member,
            Vec::new(),
        )
    };
    let ping = peer("Ping").unwrap_or_else(|error| panic!("Ping: {}", atomos_error::said(&error)));
    assert_eq!(
        ping.returned("")
            .unwrap_or_else(|error| panic!("Ping: {}", atomos_error::said(&error))),
        []
    );
    match peer("GetMachineId") {
        Err(connection::Error::Refused { name, .. }) => {
            assert_eq!(name, "org.freedesktop.DBus.Error.UnknownMethod");
        }
        Err(error) => panic!("GetMachineId: {}", atomos_error::said(&error)),
        Ok(told) => panic!("GetMachineId was answered: {:?}", told.body()),
    }
    bus_gone(&daemon.end(bus));
}

/// The specification's signals that came to `bus`, each its member and
/// arguments, until one of `last`, or within [`PATIENCE`] at most.
fn specification_signals(bus: &mut Connection, last: &str) -> Vec<(String, Vec<Value>)> {
    let started = Instant::now();
    let mut heard = Vec::new();
    while heard.last().is_none_or(|(member, _)| member != last) {
        let left = PATIENCE.saturating_sub(started.elapsed());
        assert!(!left.is_zero(), "no {last} came, only {heard:?}");
        let Some(message) = bus.receive(left).expect("received") else {
            continue;
        };
        if message.kind() == Kind::Signal
            && message
                .interface()
                .is_some_and(|interface| *interface == FREEDESKTOP)
        {
            heard.push((
                message.member().map_or_default(ToString::to_string),
                message.body().expect("a body").to_vec(),
            ));
        }
    }
    heard
}

fn the_sender_hears_the_token_of_the_person_s_act_right_before_the_action() {
    let state = tempfile::tempdir().expect("a state directory");
    let bus = Bus::start("notifications");
    let mut shell = the_shell(&bus);
    let (daemon, _) = Daemon::start(&bus, state.path());
    let mut app = bus.connect();
    // A bystander that asks for every signal of the specification's,
    // without eavesdropping.
    let mut bystander = bus.connect();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface(FREEDESKTOP.word())
        .expect("an interface");
    bystander
        .add_match(&rule, PATIENCE)
        .expect("the rule added");
    let reply = Notify {
        actions: vec![("default".to_owned(), "Open".to_owned())],
        ..notification("A reply")
    };
    let id = shown_as(&mut app, &reply);
    // The person clicks its banner: the shell hands the compositor's token
    // for the press with the default action.
    let _ = answer(
        &mut shell,
        shell::call(&shell::INVOKE, vec![id.into(), "".into(), TOKEN.into()]),
    );
    assert_eq!(
        specification_signals(&mut app, "NotificationClosed"),
        [
            (
                "ActivationToken".to_owned(),
                vec![Value::Uint32(id), Value::from(TOKEN)]
            ),
            (
                "ActionInvoked".to_owned(),
                vec![Value::Uint32(id), Value::from("default")]
            ),
            (
                "NotificationClosed".to_owned(),
                vec![Value::Uint32(id), Value::Uint32(2)]
            ),
        ]
    );
    // The bystander's call is answered after anything that was broadcast:
    // it heard none of it.
    let _ = call(
        &mut bystander,
        FREEDESKTOP_PATH,
        FREEDESKTOP,
        "GetCapabilities",
        Vec::new(),
    );
    let mut overheard = Vec::new();
    while let Some(message) = bystander.receive(Duration::ZERO).expect("received") {
        if message.kind() == Kind::Signal
            && message
                .interface()
                .is_some_and(|interface| *interface == FREEDESKTOP)
        {
            overheard.extend(message.member().map(ToString::to_string));
        }
    }
    assert_eq!(overheard, Vec::<String>::new());
    bus_gone(&daemon.end(bus));
}

fn a_record_it_cannot_read_is_said_and_it_starts_empty() {
    let state = tempfile::tempdir().expect("a state directory");
    let record = state.path().join("atomos/notifications");
    std::fs::create_dir_all(record.parent().expect("a directory")).expect("the directory");
    std::fs::write(&record, "not a record\n").expect("written");
    let bus = Bus::start("notifications");
    let (mut daemon, line) = Daemon::start(&bus, state.path());
    // The record is named by its role, never by its path below the
    // person's home.
    assert_eq!(
        said_as(&line, Priority::Warning, &NOTIFICATIONS_RECORD_NOT_READ),
        "the notifications' record is not of its format: line 1: the first line is not \
         \"atomos-notifications\"; starting with no notifications"
    );
    serving(&daemon.line(), 0);
    bus_gone(&daemon.end(bus));
}

fn a_record_it_cannot_write_is_said_and_it_serves_on() {
    // Its place is a directory: neither read nor written, each try's new
    // record refused its rename over it.
    let state = tempfile::tempdir().expect("a state directory");
    let directory = state.path().join("atomos");
    let record = directory.join("notifications");
    std::fs::create_dir_all(&record).expect("a directory in its place");
    let bus = Bus::start("notifications");
    let (mut daemon, line) = Daemon::start(&bus, state.path());
    // Each line names the record by its role, never by its path below the
    // person's home (REQ-SEC-250, CONTRIBUTING §12d).
    let home = state.path().display().to_string();
    let said = said_as(&line, Priority::Warning, &NOTIFICATIONS_RECORD_NOT_READ);
    assert!(
        said.starts_with("the notifications' record could not be read: ")
            && said.ends_with("; starting with no notifications")
            && !said.contains(&home),
        "{line}"
    );
    let _serving = daemon.line();
    let mut client = bus.connect();
    let mut shell = the_shell(&bus);
    for index in 1..=20 {
        assert_eq!(notify(&mut client, "Kept in memory"), index);
    }
    // Said once, however often it is tried again.
    let refused = daemon.line();
    let said = said_as(&refused, Priority::Error, &NOTIFICATIONS_RECORD_NOT_WRITTEN);
    assert!(
        said.starts_with("the notifications' record could not be put in place: ")
            && said.ends_with("; tried again each second")
            && !said.contains(&home),
        "{refused}"
    );
    assert_eq!(summaries(&mut shell).len(), 20);
    // A second try or more, each failing unsaid. Each try opens the
    // record's directory to sync it: the kernel's `IN_OPEN` of the
    // directory itself (the test kit's `watched::Openings`), watched only
    // after the first try said its failure, so that the first opening told
    // is a later try's.
    assert!(
        atomos_testkit::watched::Openings::of(&directory).reached(1, PATIENCE),
        "the daemon never tried to write the record again"
    );
    // The disk is given back: the next try writes what waited.
    std::fs::remove_dir(&record).expect("the directory removed");
    let again = daemon.line();
    assert_eq!(
        said_as(&again, Priority::Info, &NOTIFICATIONS_RECORD_WRITTEN_AGAIN),
        "the notifications' record is written again"
    );
    assert_eq!(recorded(&record), 20);
    // Nothing waits as the bus goes: the next line is its going.
    bus_gone(&daemon.end(bus));
}

fn a_record_it_cannot_write_is_tried_once_more_as_it_stops() {
    let state = tempfile::tempdir().expect("a state directory");
    std::fs::write(state.path().join("atomos"), "").expect("a file in its place");
    let bus = Bus::start("notifications");
    let (mut daemon, _) = Daemon::start(&bus, state.path());
    let _serving = daemon.line();
    let mut client = bus.connect();
    assert_eq!(notify(&mut client, "Kept in memory"), 1);
    let refused = daemon.line();
    said_as(&refused, Priority::Error, &NOTIFICATIONS_RECORD_NOT_WRITTEN);
    // Still waiting: tried as it stops, and said again, since what that
    // last try does not write is lost.
    let pid = Pid::from_raw(i32::try_from(daemon.child.id()).expect("a pid")).expect("a pid");
    kill_process(pid, Signal::TERM).expect("SIGTERM sent");
    let again = daemon.line();
    said_as(&again, Priority::Error, &NOTIFICATIONS_RECORD_NOT_WRITTEN);
    let (succeeded, said) = daemon.stop();
    assert!(succeeded, "{said}");
    stopping(&said, "SIGTERM");
}

fn a_flood_of_calls_holds_back_neither_a_stop_nor_its_write() {
    let state = tempfile::tempdir().expect("a state directory");
    let record = state.path().join("atomos/notifications");
    let bus = Bus::start("notifications");
    let (daemon, _) = Daemon::start(&bus, state.path());
    let pid = Pid::from_raw(i32::try_from(daemon.child.id()).expect("a pid")).expect("a pid");
    let mut client = bus.connect();
    // `count` calls that ask no answer, sent while the daemon is stopped
    // and reads nothing, so that they wait in its socket all at once; the
    // bus's answer after it passed every one of them on.
    let flood = |client: &mut Connection, count: usize| {
        kill_process(pid, Signal::STOP).expect("SIGSTOP sent");
        for index in 0..count {
            let call = notification(&format!("Flood {index}"))
                .call()
                .unwrap_or_else(|error| panic!("a call: {}", atomos_error::said(&error)))
                .with_flags(Flags::NO_REPLY_EXPECTED);
            let _ = client.send(&call, PATIENCE).expect("sent");
        }
        let _ = client
            .name_owner(FREEDESKTOP.word(), PATIENCE)
            .expect("the owner");
    };
    // Turn after turn, every one handled, the next call answered after.
    flood(&mut client, 2 * TURN);
    kill_process(pid, Signal::CONT).expect("SIGCONT sent");
    let first = u32::try_from(2 * TURN).expect("a count");
    assert_eq!(notify(&mut client, "Answered"), first + 1);
    // SIGTERM with a flood: it stops a turn or two in, with what it
    // handled written -- the next number tells how many it took.
    flood(&mut client, 4 * TURN);
    kill_process(pid, Signal::TERM).expect("SIGTERM sent");
    kill_process(pid, Signal::CONT).expect("SIGCONT sent");
    let (succeeded, said) = daemon.stop();
    assert!(succeeded, "{said}");
    let (daemon, _) = Daemon::start(&bus, state.path());
    let handled = notify(&mut client, "After") - first - 2;
    assert!(
        (1..=u32::try_from(2 * TURN).expect("a count")).contains(&handled),
        "{handled} handled of {}",
        4 * TURN
    );
    assert_eq!(recorded(&record), PER_APP);
    bus_gone(&daemon.end(bus));
}

fn another_owner_of_its_name_ends_it() {
    let bus = Bus::start("notifications");
    let mut other = bus.connect();
    assert_eq!(
        other
            .request_name(FREEDESKTOP, 4, PATIENCE)
            .expect("the name"),
        1
    );
    let out = Run::new(PROGRAM)
        .env("DBUS_SESSION_BUS_ADDRESS", bus.address())
        .env("XDG_STATE_HOME", "/nonexistent")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(
        ended_saying(&out.stderr),
        "org.freedesktop.Notifications has another owner on the session bus"
    );
}

/// What the daemon said on `stderr` as it ended failed: its one line, an
/// entry of [`NOTIFICATIONS_NOT_SERVED`], and the why it says.
#[track_caller]
fn ended_saying(stderr: &[u8]) -> String {
    let said = String::from_utf8_lossy(stderr);
    let line = said
        .strip_suffix('\n')
        .filter(|line| !line.contains('\n'))
        .unwrap_or_else(|| panic!("not one line: {said:?}"));
    said_as(line, Priority::Error, &NOTIFICATIONS_NOT_SERVED)
}

fn without_a_bus_or_a_place_for_its_state_it_says_why_and_ends() {
    // No bus named, nor a runtime directory to find it in.
    let no_bus = Run::new(PROGRAM)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!no_bus.status.success(), "{no_bus:?}");
    assert_eq!(
        ended_saying(&no_bus.stderr),
        "neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR names the session bus"
    );
    // No state directory: neither variable names an absolute path, unset
    // or relative alike (the XDG Base Directory Specification).
    for (state, home) in [(None, None), (Some("state"), Some("home"))] {
        let mut run =
            Run::new(PROGRAM).env("DBUS_SESSION_BUS_ADDRESS", atomos_testkit::bus::CLOSED);
        run = match state {
            Some(state) => run.env("XDG_STATE_HOME", state),
            None => run.env_remove("XDG_STATE_HOME"),
        };
        run = match home {
            Some(home) => run.env("HOME", home),
            None => run.env_remove("HOME"),
        };
        let no_state = run
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!no_state.status.success(), "{no_state:?}");
        assert_eq!(
            ended_saying(&no_state.stderr),
            "there is no place to keep the notifications: neither XDG_STATE_HOME nor HOME names \
             an absolute path"
        );
    }
    // A bus that is not there: the client's failure, said whole.
    let home = tempfile::tempdir().expect("a home");
    let gone = Run::new(PROGRAM)
        .env("DBUS_SESSION_BUS_ADDRESS", atomos_testkit::bus::CLOSED)
        .env_remove("XDG_STATE_HOME")
        .env("HOME", home.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!gone.status.success(), "{gone:?}");
    assert!(!ended_saying(&gone.stderr).is_empty(), "{gone:?}");
}

/// Verifies: R21.2. Technique: example. Oracle: specification -- the XDG
/// Base Directory Specification: a relative path in `XDG_STATE_HOME` is
/// invalid and ignored, and the default under `HOME` is used.
fn a_relative_state_home_is_ignored_for_the_one_in_the_home() {
    let home = tempfile::tempdir().expect("a home");
    let bus = Bus::start("notifications");
    let (daemon, line) =
        Daemon::start_at_home(&bus, Path::new("relative/state"), Some(home.path()));
    serving(&line, 0);
    // The record is named by its role alone: where it is, its first
    // notification shows.
    let mut client = bus.connect();
    assert_eq!(notify(&mut client, "First"), 1);
    on_disk(&home.path().join(".local/state/atomos/notifications"), 1);
    bus_gone(&daemon.end(bus));
}

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_notifications::command_line::COMMAND_LINE`: the help, the
/// version line of decision 0068, GNU's refusal with the usage status).
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered(
            std::path::Path::new(PROGRAM),
            &atomos_notifications::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}

fn it_links_debian_s_c_library_alone() {
    // No GLib and no libdbus: the bus through atomos-dbus (decision 0150).
    let linked = atomos_testkit::linked::read(PROGRAM).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(linked.libraries, ["libc.so.6", "libgcc_s.so.1"]);
}
