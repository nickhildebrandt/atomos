// SPDX-License-Identifier: Apache-2.0

//! What `atomos-realtime` does run as a program: answers its command line
//! as its tree says, `--help` and `--version` among it; serves the bus
//! `DBUS_SYSTEM_BUS_ADDRESS` names -- a bus of the test's own -- once it
//! holds its name, saying `READY=1` to the socket `NOTIFY_SOCKET` names,
//! and refuses this test, which is neither a compositor nor a sound server
//! of the machine's -- and, without `CAP_SYS_NICE`, grants nothing at all,
//! as it says; ends with 0 when its bus ends; and ends with 1, said,
//! where it cannot reach its bus or its name is another's.

mod common;

use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixDatagram;
use std::process::{Child, Stdio};

use atomos_cryptography::tls::Uninterrupted;
use atomos_dbus::value::Value;
use atomos_journal::message::Message;
use atomos_journal::message::realtime::{
    REALTIME_CALLER_NOT_ENTITLED, REALTIME_SERVICE_FAILED, REALTIME_UNGUARDED,
};
use atomos_realtime::service::{INTERFACE, NAME, PATH};
use atomos_testkit::timeout::Timeout;
use atomos_testkit_oracles::dbus_daemon::DbusDaemon;

use common::{PATIENCE, answered, call};

/// The program, started on the bus at `address`, telling systemd's socket
/// at `notify`; what it says on standard error kept.
fn started(address: &str, notify: &std::path::Path) -> Child {
    atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-realtime"))
        .env("DBUS_SYSTEM_BUS_ADDRESS", address)
        .env("NOTIFY_SOCKET", notify)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program starts")
}

/// What `child` said on standard error, once it ended within its bound.
fn ended_saying(child: Child) -> (Option<i32>, String) {
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Start).expect("waited for"),
        "the program ended"
    );
    let output = child.wait_with_output().expect("its output");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_realtime::command_line::COMMAND_LINE`: the help, the version
/// line of decision 0068, GNU's refusal with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit_programs::command_line::unanswered(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-realtime")),
            &atomos_realtime::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}

#[test]
fn the_program_serves_its_bus_and_refuses_whoever_may_not_ask() {
    let mut bus = DbusDaemon::session("realtime");
    let directory = atomos_testkit::shallow::directory("realtime-notify").expect("a directory");
    let notify = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&notify).expect("systemd's socket");
    let program = started(bus.address(), &notify);
    // Ready once its name is its own: then it answers.
    let mut said = [0_u8; 64];
    let Ok(length) = Uninterrupted::new(&systemd, Timeout::Start.duration())
        .received(|socket| socket.recv(&mut said))
    else {
        panic!("no READY=1 said: {:?}", ended_saying(program));
    };
    assert_eq!(&said[..length], b"READY=1");
    let mut client = bus.connect();
    assert!(client.name_owner(NAME, PATIENCE).expect("asked").is_some());
    let thread = atomos_syscall::thread::gettid().expect("this thread");
    let pid = std::process::id();
    let uid = atomos_testkit_bus::peers::own_uid();
    let refused = answered(
        &mut client,
        &call(
            NAME,
            PATH,
            INTERFACE,
            "MakeThreadRealtime",
            vec![
                u64::from(thread.as_raw_nonzero().get().cast_unsigned()).into(),
                Value::Uint32(1),
            ],
        ),
    )
    .expect_err("refused");
    let neither = format!(
        "process {pid} of user {uid} is neither the compositor of a session at a seat's screen \
         nor that person's sound server"
    );
    assert_eq!(
        refused,
        (
            "org.freedesktop.DBus.Error.AccessDenied".to_owned(),
            neither
        )
    );
    // A second program finds the name taken.
    let second = started(bus.address(), &directory.path().join("nobody"));
    let (code, said) = ended_saying(second);
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(
        heads(&said),
        [said_as(3, &REALTIME_SERVICE_FAILED)],
        "{said}"
    );
    bus.stop();
    let (code, said) = ended_saying(program);
    assert_eq!(code, Some(0), "{said}");
    // Without CAP_SYS_NICE, as a test runs, the canary is not set to
    // the top of ordinary scheduling, and the service says that it grants
    // nothing; who asks is judged first all the same. The bus's end is
    // systemd's to say.
    assert_eq!(
        heads(&said),
        [
            said_as(3, &REALTIME_UNGUARDED),
            said_as(5, &REALTIME_CALLER_NOT_ENTITLED)
        ],
        "{said}"
    );
}

/// The head of each line `said` -- standard error, no journal's stream:
/// each entry's priority and its message's name.
fn heads(said: &str) -> Vec<&str> {
    said.lines()
        .map(|line| line.split_once("] ").map_or(line, |(head, _)| head))
        .collect()
}

/// The head of a line of `message` at the priority `level`, as
/// [`heads`] reads it.
fn said_as(level: u8, message: &Message) -> String {
    format!("<{level}>[{}", message.name)
}

#[test]
fn the_program_with_its_bus_named_by_no_text_says_so_and_ends() {
    // An address is text: atomos-dbus's reader of the variable refuses
    // another value rather than take the system bus's default for it.
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-realtime"))
        .env(
            "DBUS_SYSTEM_BUS_ADDRESS",
            std::ffi::OsStr::from_bytes(b"unix:path=/nonexistent\xff"),
        )
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        heads(&said),
        [said_as(3, &REALTIME_SERVICE_FAILED)],
        "{said}"
    );
    assert!(
        said.contains("DBUS_SYSTEM_BUS_ADDRESS holds no UTF-8 text"),
        "{said}"
    );
}

#[test]
fn the_program_without_its_bus_says_so_and_ends() {
    let directory = atomos_testkit::shallow::directory("realtime-nobus").expect("a directory");
    let program = started(
        &format!("unix:path={}", directory.path().join("nothing").display()),
        &directory.path().join("nobody"),
    );
    let (code, said) = ended_saying(program);
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(
        heads(&said),
        [said_as(3, &REALTIME_SERVICE_FAILED)],
        "{said}"
    );
}
