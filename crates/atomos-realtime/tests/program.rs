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

use std::os::unix::net::UnixDatagram;
use std::process::{Child, Stdio};

use atomos_cryptography::tls::Uninterrupted;
use atomos_dbus::value::Value;
use atomos_realtime::service::{INTERFACE, NAME, PATH};
use atomos_testkit::timeout::Timeout;

use common::{Bus, PATIENCE, answered, call};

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
        atomos_testkit::command_line::unanswered(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-realtime")),
            &atomos_realtime::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}

#[test]
fn the_program_serves_its_bus_and_refuses_whoever_may_not_ask() {
    let mut bus = Bus::start();
    let directory = atomos_testkit::shallow::directory("realtime-notify").expect("a directory");
    let notify = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&notify).expect("systemd's socket");
    let program = started(&bus.address, &notify);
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
    let uid = atomos_testkit::peers::own_uid();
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
            neither.clone()
        )
    );
    // A second program finds the name taken.
    let second = started(&bus.address, &directory.path().join("nobody"));
    assert_eq!(
        ended_saying(second),
        (
            Some(1),
            "<3>atomos-realtime: org.freedesktop.RealtimeKit1 is owned by another process\n"
                .to_owned()
        )
    );
    bus.stop();
    let (code, said) = ended_saying(program);
    assert_eq!(code, Some(0), "{said}");
    // Without CAP_SYS_NICE, as a test runs, the canary is not set to
    // the top of ordinary scheduling, and the service says that it grants
    // nothing; who asks is judged first all the same.
    assert_eq!(
        said,
        format!(
            "<3>atomos-realtime: no thread is granted while nothing guards against starvation: \
             the canary could not be set to nice -20: {}\n\
             <5>atomos-realtime: refused realtime scheduling to thread {} of user {uid}: \
             {neither}\n<6>atomos-realtime: the system bus ended\n",
            std::io::Error::from_raw_os_error(atomos_syscall_process::Errno::ACCESS.raw_os_error()),
            thread.as_raw_nonzero().get()
        )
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
    assert!(
        said.starts_with("<3>atomos-realtime: the system bus failed: "),
        "{said}"
    );
}
