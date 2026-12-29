// SPDX-License-Identifier: GPL-3.0-or-later

//! The protected dialog's questions while the compositor can open no more
//! descriptors (the review archreview-r21's R21-11; roadmap M22.227): the
//! question whose end the kernel cut is refused alone, and the login
//! daemon's connection stays, so that one app's exhaustion takes no later
//! approval away. A test binary of its own, since it lowers the limit of
//! the whole process for a moment.

mod common;

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use atomos_compositor::questions::{INTERFACE, LIMIT};
use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_QUESTION_REFUSED;
use atomos_json::{Value, json};
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Message, Reply};

use common::said::Parts as _;
use common::world::World;

/// The session's name, as logind would name it.
const SESSION: &str = "s7";

/// A question of this session opened as `cookie`, said on `daemon` with
/// the compositor's end beside it: the dialog's end.
fn opened(daemon: &mut Connection, cookie: &str) -> UnixStream {
    let (dialog, compositor) = UnixStream::pair().expect("a socket pair");
    let Value::Object(parameters) =
        json!({"opened": {"cookie": cookie, "session": SESSION, "kind": "prompt"}})
    else {
        panic!("an object");
    };
    let reply = Reply {
        parameters,
        continues: true,
        error: None,
    };
    daemon.send(&reply.json(), vec![OwnedFd::from(compositor)]);
    assert!(daemon.flush().expect("sent"));
    dialog
}

/// The calls the compositor sent so far, by method and cookie.
fn calls(daemon: &mut Connection) -> Vec<(String, Option<Value>)> {
    while daemon.fill().expect("the connection read") == Filled::Read {}
    let mut calls = Vec::new();
    while let Some(received) = daemon.received().expect("a message") {
        if let Message::Call(call) = received.message {
            calls.push((call.method, call.parameters.get("cookie").cloned()));
        }
    }
    calls
}

/// Verifies: R22.33, R22.34. Technique: fault-injection. Oracle: specification.
///
/// The kernel's cut, injected by the process's descriptor limit, with no
/// room for one more: the question whose end could not be received is
/// refused and said, its end closed, and the daemon's connection is kept
/// -- the next question is served.
#[test]
fn a_question_whose_end_cannot_be_received_is_refused_alone() {
    let mut world = World::new(60_000);
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    world.session.attend_questions(theirs, SESSION);
    let mut daemon = Connection::new(ours, LIMIT, Descriptors::Taken);
    let mut dialog = opened(&mut daemon, "q1");
    let before = getrlimit(Resource::Nofile).expect("the limit");
    // No room at all, whatever the table of descriptors holds: a limit of
    // none refuses every new descriptor. A limit at the count of those open
    // left room wherever a number below it was free -- one another thread
    // closed meanwhile (Mesa's, which closes its own a moment after the
    // session is made; under load inside the test's window, 2026-12-27),
    // or one below a descriptor the process was started with (every run
    // with a descriptor at 50 failed).
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(0),
            maximum: before.maximum,
        },
    )
    .expect("lowered");
    world.session.read_questions();
    setrlimit(Resource::Nofile, before).expect("restored");
    assert_eq!(
        world.session.take_said().parts(),
        [(
            Priority::Warning,
            &COMPOSITOR_QUESTION_REFUSED,
            "refused a connection of the question q1: its end could not be received, the \
             compositor can open no more descriptors"
                .to_owned()
        )]
    );
    let refused = format!("{INTERFACE}.Refused");
    assert!(calls(&mut daemon).contains(&(refused.clone(), Some(Value::String("q1".to_owned())))),);
    // Closed already: a read that does not wait finds the end at once.
    dialog.set_nonblocking(true).expect("not blocking");
    let mut byte = [0_u8; 1];
    assert_eq!(dialog.read(&mut byte).expect("the end read"), 0);
    // The daemon is heard on: the next question is served.
    assert!(world.session.questions_descriptor().is_some());
    let _served = opened(&mut daemon, "q2");
    world.session.read_questions();
    assert_eq!(world.session.take_said().parts(), []);
    assert!(
        calls(&mut daemon)
            .iter()
            .all(|(method, _)| *method != refused)
    );
}
