// SPDX-License-Identifier: Apache-2.0

//! A bus whose every byte the test writes (`atomos_testkit::bus::Scripted`):
//! the authentication, the welcome, the numbering, and a script's or a
//! client's failure said.

use std::os::unix::net::UnixStream;

use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::message::Message;
use atomos_dbus::specified::{BUS, BUS_PATH, NAME_HAS_NO_OWNER};
use atomos_testkit::bus::Scripted;
use atomos_testkit::timeout::Timeout;

/// Verifies: the scripted bus is atomos-dbus's server side: a client
/// authenticates, is welcomed with the bus's unique name, and what it
/// asks reaches the script in order. Technique: state transition
/// (accepted, authenticated, welcomed, called). Oracle: the D-Bus
/// specification's connection setup.
#[test]
fn a_client_is_authenticated_welcomed_and_its_call_answered_by_the_script() {
    let scripted = Scripted::serve(|client| {
        let begun = client.authenticate(true);
        assert!(begun.unix_fds, "descriptors agreed");
        client.welcome();
        let call = client.message();
        assert_eq!(call.member().map(AsRef::as_ref), Some("Ask"));
        client.answer(&call, vec!["answered".into()]);
    });
    let mut connection =
        Connection::open(scripted.address(), Timeout::Answer.duration()).expect("connected");
    assert_eq!(&**connection.unique_name(), Scripted::UNIQUE);
    let call = Message::method_call("/", "Ask")
        .and_then(|call| call.with_interface(atomos_namespace::name!("Test")))
        .and_then(|call| call.with_destination("org.example"))
        .expect("a call");
    let answer = connection
        .call(&call, Timeout::Answer.duration())
        .expect("answered");
    assert_eq!(answer.body().expect("its body"), ["answered".into()]);
    scripted.ended();
}

/// Verifies: a script's refusal of a call of the bus's own methods
/// reaches the client as the bus's error -- its name and text, under the
/// bus's name, which a client believes of those methods alone.
/// Technique: partition, a refusal of the script's. Oracle: the D-Bus
/// specification's ERROR message.
#[test]
fn a_refusal_of_the_script_is_the_bus_s_error_of_the_call() {
    let scripted = Scripted::serve(|client| {
        client.authenticate(true);
        client.welcome();
        let call = client.message();
        client.refuse(&call, NAME_HAS_NO_OWNER, "nobody holds it");
    });
    let mut connection =
        Connection::open(scripted.address(), Timeout::Answer.duration()).expect("connected");
    let call = Message::method_call(BUS_PATH, "GetNameOwner")
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .and_then(|call| call.with_body(vec!["org.example.Held".into()]))
        .expect("a call");
    let refused = connection
        .call(&call, Timeout::Answer.duration())
        .expect_err("refused");
    let Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(
        (name.as_str(), text.as_str()),
        (NAME_HAS_NO_OWNER.word(), "nobody holds it")
    );
    scripted.ended();
}

/// Verifies: what a script sends is numbered by the bus's own count,
/// and bytes written as they are reach the client unchanged. Technique:
/// partition (sent as a message, encoded and written). Oracle: the
/// specification's serial, counted from 1.
#[test]
fn the_bus_numbers_its_messages_and_writes_bytes_as_they_are() {
    let scripted = Scripted::serve(|client| {
        let signal =
            Message::signal("/", atomos_namespace::name!("Test"), "Said").expect("a signal");
        // The socket is the bus's own, at its path.
        let local = client.stream().local_addr().expect("its address");
        assert!(
            local
                .as_pathname()
                .is_some_and(|path| path.ends_with("bus")),
            "{local:?}"
        );
        let (first, bytes) = client.encoded(&signal);
        assert_eq!(first, 1);
        client.write(&bytes);
        assert_eq!(client.send(&signal), 2);
        assert!(client.read_some().is_empty(), "the client closed");
    });
    let mut stream = UnixStream::connect(scripted.address().trim_start_matches("unix:path="))
        .expect("connected");
    let mut read = Vec::new();
    while Message::length(&read)
        .expect("a frame")
        .is_none_or(|length| read.len() < 2 * length)
    {
        read.extend(chunk(&mut stream));
    }
    let length = Message::length(&read)
        .expect("a frame")
        .expect("its length");
    let first = Message::read(&read[..length]).expect("a message");
    let second = Message::read(&read[length..]).expect("a message");
    assert_eq!(
        (
            first.serial().map(u32::from),
            second.serial().map(u32::from)
        ),
        (Some(1), Some(2))
    );
    drop(stream);
    scripted.ended();
}

/// What `stream` has now.
fn chunk(stream: &mut UnixStream) -> Vec<u8> {
    let mut chunk = vec![0_u8; 4096];
    let count = std::io::Read::read(stream, &mut chunk).expect("read");
    chunk.truncate(count);
    chunk
}

/// Verifies: a script that fails fails the test that waits for its end,
/// with the script's own words. Technique: fault injection. Oracle: the
/// script's panic.
#[test]
#[should_panic(expected = "the client closed the connection")]
fn a_script_that_fails_fails_its_test() {
    let scripted = Scripted::serve(|client| {
        let _ = client.message();
    });
    let stream = UnixStream::connect(scripted.address().trim_start_matches("unix:path="))
        .expect("connected");
    drop(stream);
    scripted.ended();
}

/// Verifies: a client that goes during the authentication fails the
/// script with those words, never a wait. Technique: fault injection.
/// Oracle: the script's panic.
#[test]
#[should_panic(expected = "the client closed the connection during the authentication")]
fn a_client_gone_during_the_authentication_fails_the_script() {
    let scripted = Scripted::serve(|client| {
        client.authenticate(false);
    });
    let mut stream = UnixStream::connect(scripted.address().trim_start_matches("unix:path="))
        .expect("connected");
    std::io::Write::write_all(&mut stream, b"\0").expect("the nul byte");
    drop(stream);
    scripted.ended();
}

/// Verifies: a client the bus never welcomes is refused within its
/// wait, and the script sees it go. Technique: boundary (the
/// authentication never answered). Oracle: atomos-dbus's own deadline.
#[test]
fn a_client_never_answered_gives_up_within_its_wait() {
    let scripted = Scripted::serve(|client| {
        assert_eq!(client.read_some().first(), Some(&0), "the nul byte first");
        while !client.read_some().is_empty() {}
    });
    let refused = Connection::open(scripted.address(), std::time::Duration::from_millis(200))
        .expect_err("never answered");
    assert!(matches!(refused, Error::TimedOut(_)), "{refused:?}");
    scripted.ended();
}
