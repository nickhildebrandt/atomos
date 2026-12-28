// SPDX-License-Identifier: Apache-2.0

//! `atomos-search-feed` as its socket unit runs it: it serves the connection
//! on its standard input and says to the journal how it ended; any argument
//! is no command of it. What its peer asked and was answered -- a home
//! refused, a message that is none, a peer gone -- ends it with success, so
//! that no person who may connect can fail its unit, and with it a boot's
//! check and a version's trial; a fault of its own fails it
//! (`atomos_journal::per_connection`). It keeps its standard error as its
//! journal, where an entry is its priority, its message's name and its
//! text.

mod common;

use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, Output, Stdio};

use atomos_journal::message::Message;
use atomos_journal::message::search_feed::{
    SEARCH_FEED_CONNECTION_NOT_SERVED, SEARCH_FEED_NOT_STARTED,
};
use atomos_json::Map;
use atomos_search_feed_interface::refusal::Refusal;
use atomos_search_feed_interface::{GRANT, LIMIT, PATIENCE};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::message::Call;

use common::opened;

/// The program started as its socket unit starts it: the connection
/// `connection` its standard input, what it says on standard error --
/// raised, so that what it says at debug, a peer's fault, is said
/// (decision 0352).
fn started(connection: UnixStream) -> Child {
    atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-search-feed"))
        .env("DEBUG_INVOCATION", "1")
        .stdin(Stdio::from(OwnedFd::from(connection)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// How `program` ended, waited for no longer than an answer takes.
fn ended(program: Child) -> Output {
    let in_time = atomos_testkit::run::ended(&program, Timeout::Answer)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let output = program
        .wait_with_output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(in_time, "the program did not end in time: {output:?}");
    output
}

/// The one entry `out` said on its standard error, asserted of `message`
/// at the priority `level`: its text.
fn said_once(out: &Output, level: u8, message: &Message) -> String {
    let said = String::from_utf8_lossy(&out.stderr);
    let text = said
        .strip_prefix(&format!("<{level}>[{}] ", message.name))
        .and_then(|text| text.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("one entry of {}: {said}", message.name));
    assert!(!text.contains('\n'), "{said}");
    text.to_owned()
}

// Requirement: a home the feed refuses never fails its unit (decision 0205
// point 6 refuses it; systemd-boot-check-no-failures counts a failed unit).
// Technique: the program run as its socket starts it, a person's home that
// is no mount's root passed over a real connection. Oracle: the reply the
// peer reads, the line the journal is told, and the exit status systemd
// would count.
#[test]
fn a_home_it_refuses_is_said_to_the_peer_and_to_the_journal_and_ends_with_success() {
    let home = tempfile::tempdir().expect("a home");
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let program = started(theirs);
    let mut client = Client::over(ours, LIMIT);
    let mut call = Call::new(GRANT, Map::new());
    call.upgrade = true;
    let answer = client
        .call(&call, vec![opened(home.path())], PATIENCE)
        .expect("answered");
    assert_eq!(Refusal::of(&answer.reply), Refusal::NoMountRoot);
    drop(client);
    let out = ended(program);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        said_once(&out, 7, &SEARCH_FEED_CONNECTION_NOT_SERVED),
        "the connection was not served: the feed was refused: the directory is no mount's root, \
         so its file system holds more than the home"
    );
}

// Requirement: nothing a peer sends fails the unit. Technique: what is no
// message, and a peer gone before it said anything, each over a real
// connection. Oracle: the exit status and the line's priority.
#[test]
fn what_is_no_call_and_a_peer_gone_end_it_with_success_said_at_debug() {
    for (sent, said) in [
        (
            &b"garbage\0"[..],
            "the connection was not served: the Varlink exchange failed: a message could not be \
             read",
        ),
        (
            b"",
            "the connection was not served: the Varlink exchange failed: the peer ended the \
             connection",
        ),
    ] {
        let (mut ours, theirs) = UnixStream::pair().expect("a pair");
        let program = started(theirs);
        ours.write_all(sent).expect("sent");
        drop(ours);
        let out = ended(program);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let told = said_once(&out, 7, &SEARCH_FEED_CONNECTION_NOT_SERVED);
        assert!(told.starts_with(said), "{told}");
    }
}

// Requirement: a fault of the service's own fails its unit. Technique:
// standard input that is no connection -- a pipe, where the socket unit
// passes one: the kernel cannot say who connected. Oracle: exit status 1,
// said as an error.
#[test]
fn a_standard_input_that_is_no_connection_fails_it_said_as_an_error() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-search-feed"))
        .stdin("")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    let text = said_once(&out, 3, &SEARCH_FEED_CONNECTION_NOT_SERVED);
    assert!(
        text.ends_with(&format!(
            ": the kernel could not say who connected: {}",
            std::io::Error::from_raw_os_error(88)
        )),
        "{text}"
    );
}

#[test]
fn anything_else_is_answered_with_how_it_is_run() {
    for arguments in [&["serve"][..], &["feed", "again"]] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-search-feed"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(
            said_once(&out, 3, &SEARCH_FEED_NOT_STARTED),
            "usage: atomos-search-feed (its socket unit runs it, a connection on standard input)"
        );
    }
}
