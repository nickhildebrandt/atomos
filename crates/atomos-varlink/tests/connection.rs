// SPDX-License-Identifier: Apache-2.0

//! A connection over a socket pair, against the kernel: messages cut at
//! their NUL however the bytes come, each with the descriptors sent with
//! it and no other's, what is sent queued and sent as the socket takes it,
//! and every bound refused -- a message too long, descriptors where none
//! are taken, with no message's first byte, or too many at once, a peer
//! gone in the middle of a message.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_json::Map;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::{MAX_DESCRIPTORS, SendFlags, sendmsg};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::connection::{Connection, Descriptors, Error, Filled, Received};
use atomos_varlink::framer;
use atomos_varlink::message::{Call, Message, Reply};

/// A connection that takes descriptors at one end, and the plain socket of
/// the other.
fn pair(taken: Descriptors, limit: usize) -> (Connection, UnixStream) {
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    (Connection::new(ours, limit, taken), theirs)
}

/// Waits until `connection` has something to read.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn readable(connection: &Connection) {
    let left = Timeout::Answer.duration();
    let timeout = Timespec {
        tv_sec: i64::try_from(left.as_secs()).expect("seconds"),
        tv_nsec: 0,
    };
    let mut watched = [PollFd::new(connection, PollFlags::IN)];
    let ready = atomos_syscall::event::poll(&mut watched, Some(&timeout)).expect("waited");
    assert_eq!(ready, 1, "nothing came within {left:?}");
}

/// The next message, read as it comes.
fn received(connection: &mut Connection) -> Received {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        if let Some(received) = connection.received().expect("read") {
            return received;
        }
        assert!(Instant::now() < deadline, "no message came");
        if connection.fill().expect("filled") == Filled::Waiting {
            readable(connection);
        }
    }
}

/// A file of the test's own, with `content`.
fn file(content: &[u8]) -> File {
    let mut file = tempfile::tempfile().expect("a file");
    file.write_all(content).expect("written");
    file
}

/// Whether `descriptor` is the same file as `file`.
fn same(descriptor: OwnedFd, file: &File) -> bool {
    let theirs = File::from(descriptor).metadata().expect("its metadata");
    let ours = file.metadata().expect("its metadata");
    (theirs.dev(), theirs.ino()) == (ours.dev(), ours.ino())
}

fn call(method: &str) -> Vec<u8> {
    Call::new(method, Map::new()).json()
}

#[test]
fn messages_are_cut_at_their_nul_however_the_bytes_come() {
    let (mut connection, mut theirs) = pair(Descriptors::Refused, 1024);
    assert_eq!(connection.fill().expect("nothing yet"), Filled::Waiting);
    let mut bytes = call("a.b.First");
    bytes.push(0);
    bytes.extend_from_slice(&call("a.b.Second"));
    bytes.push(0);
    let (head, tail) = bytes.split_at(7);
    theirs.write_all(head).expect("sent");
    assert_eq!(connection.fill().expect("read"), Filled::Read);
    assert!(connection.received().expect("not whole yet").is_none());
    theirs.write_all(tail).expect("sent");
    let first = received(&mut connection);
    let second = received(&mut connection);
    let method = |received: Received| match received.message {
        Message::Call(call) => call.method,
        Message::Reply(reply) => panic!("a reply: {reply:?}"),
    };
    assert_eq!(method(first), "a.b.First");
    assert_eq!(method(second), "a.b.Second");
    drop(theirs);
    assert_eq!(connection.fill().expect("ended"), Filled::Ended);
}

#[test]
fn a_message_s_descriptors_come_with_it_and_with_no_other() {
    let (sending, receiving) = UnixStream::pair().expect("a socket pair");
    let mut sending = Connection::new(sending, 1024, Descriptors::Taken);
    let mut receiving = Connection::new(receiving, 1024, Descriptors::Taken);
    let one = file(b"one");
    let two = file(b"two");
    // Three messages before the other end reads any: the first without
    // descriptors, the second with two, the third with one.
    sending.send(&call("a.b.Plain"), Vec::new());
    sending.send(
        &call("a.b.Two"),
        vec![
            one.as_fd().try_clone_to_owned().expect("a copy"),
            two.as_fd().try_clone_to_owned().expect("a copy"),
        ],
    );
    sending.send(
        &Reply::new(Map::new()).json(),
        vec![two.as_fd().try_clone_to_owned().expect("a copy")],
    );
    assert!(sending.queued() > 0);
    assert_eq!(sending.queued_messages(), 3);
    assert!(sending.flush().expect("sent"));
    assert_eq!(sending.queued(), 0);
    assert_eq!(sending.queued_messages(), 0);
    let plain = received(&mut receiving);
    assert!(plain.descriptors.is_empty());
    let two_of_them = received(&mut receiving);
    let mut descriptors = two_of_them.descriptors.into_iter();
    assert!(same(descriptors.next().expect("the first"), &one));
    assert!(same(descriptors.next().expect("the second"), &two));
    assert!(descriptors.next().is_none());
    let reply = received(&mut receiving);
    assert!(matches!(reply.message, Message::Reply(_)));
    assert_eq!(reply.descriptors.len(), 1);
    assert!(same(
        reply.descriptors.into_iter().next().expect("one"),
        &two
    ));
}

/// A call that carries a secret, queued from the secret memory it was
/// written into, goes out on the wire as any message does -- its frame and
/// its NUL -- between two plain ones, and is read back whole, in order.
#[test]
fn a_secret_call_is_sent_from_its_own_frame_between_plain_ones() {
    let (sending, receiving) = UnixStream::pair().expect("a socket pair");
    let mut sending = Connection::new(sending, 1024, Descriptors::Refused);
    let mut receiving = Connection::new(receiving, 1024, Descriptors::Refused);
    sending.send(&call("a.b.Before"), Vec::new());
    let frame = atomos_varlink::message::secret_call("a.b.Answer", "answer", "a secret");
    let length = frame.len();
    sending.send_secret(frame, Vec::new());
    sending.send(&call("a.b.After"), Vec::new());
    assert_eq!(
        sending.queued(),
        call("a.b.Before").len() + 1 + length + 1 + call("a.b.After").len() + 1
    );
    assert!(sending.flush().expect("sent"));
    let methods: Vec<String> = (0..3)
        .map(|_| match received(&mut receiving).message {
            Message::Call(call) => call.method,
            other @ Message::Reply(_) => panic!("no call: {other:?}"),
        })
        .collect();
    assert_eq!(methods, ["a.b.Before", "a.b.Answer", "a.b.After"]);
}

#[test]
fn what_the_socket_does_not_take_waits_and_is_sent_later() {
    let (ours, mut theirs) = UnixStream::pair().expect("a socket pair");
    let mut sending = Connection::new(ours, 1 << 24, Descriptors::Refused);
    // Nothing waiting: a wait waits for what comes alone.
    assert_eq!(sending.interest(), PollFlags::IN);
    // A message larger than the socket's buffer: sent in parts.
    let parameters = atomos_json::json!({ "filler": "x".repeat(1 << 21) });
    let atomos_json::Value::Object(parameters) = parameters else {
        panic!("an object");
    };
    let big = Call::new("a.b.Big", parameters).json();
    sending.send(&big, vec![file(b"x").into()]);
    assert!(!sending.flush().expect("in part"));
    assert!(sending.queued() > 0);
    // Sent in part, a wait waits for room to send the rest too.
    assert_eq!(sending.interest(), PollFlags::IN | PollFlags::OUT);
    // Sent in part, it is still one message waiting.
    assert_eq!(sending.queued_messages(), 1);
    let mut read = Vec::new();
    let mut chunk = vec![0; 1 << 16];
    while read.len() < big.len() + 1 {
        let count = std::io::Read::read(&mut theirs, &mut chunk).expect("read");
        read.extend_from_slice(&chunk[..count]);
        sending.flush().expect("on");
    }
    assert_eq!(&read[..big.len()], &big[..]);
    assert_eq!(read[big.len()], 0);
    assert_eq!(sending.queued(), 0);
    assert_eq!(sending.interest(), PollFlags::IN);
}

#[test]
fn a_message_longer_than_the_connection_takes_is_refused() {
    let (mut connection, mut theirs) = pair(Descriptors::Refused, 8);
    theirs.write_all(b"{\"parameters\":{}}\0").expect("sent");
    readable(&connection);
    assert_eq!(connection.fill().expect("read"), Filled::Read);
    assert!(matches!(
        connection.received(),
        Err(Error::Framing(framer::Error::TooLong(8)))
    ));
    let (mut connection, mut theirs) = pair(Descriptors::Refused, 8);
    theirs.write_all(b"123456789").expect("sent");
    readable(&connection);
    // Refused before it is held whole.
    assert!(matches!(
        connection.fill(),
        Err(Error::Framing(framer::Error::TooLong(8)))
    ));
}

#[test]
fn messages_sent_ahead_of_their_answers_are_held_to_a_bound() {
    let (mut connection, mut theirs) = pair(Descriptors::Refused, 8);
    // Each message within the limit, more of them than are held.
    let ahead = b"{}\0".repeat(framer::AHEAD * 9 / 3 + 1);
    theirs.write_all(&ahead).expect("sent");
    readable(&connection);
    let error = loop {
        match connection.fill() {
            Ok(Filled::Read) => {}
            Ok(other) => panic!("{other:?}"),
            Err(error) => break error,
        }
    };
    assert!(matches!(error, Error::Framing(framer::Error::Ahead(36))));
    assert_eq!(
        error.to_string(),
        "more than 36 bytes were sent ahead of their answers"
    );
    assert!(connection.holds_message());
}

#[test]
fn what_is_not_a_message_ends_the_connection() {
    let (mut connection, mut theirs) = pair(Descriptors::Refused, 64);
    theirs.write_all(b"[]\0").expect("sent");
    let error = loop {
        match connection.received() {
            Err(error) => break error,
            Ok(Some(received)) => panic!("read: {received:?}"),
            Ok(None) => {
                readable(&connection);
                connection.fill().expect("read");
            }
        }
    };
    assert_eq!(error.to_string(), "a message could not be read");
    assert!(matches!(error, Error::Message(_)));
}

#[test]
fn a_peer_gone_in_the_middle_of_a_message_is_said_so() {
    let (mut connection, mut theirs) = pair(Descriptors::Refused, 64);
    theirs.write_all(b"{\"par").expect("sent");
    drop(theirs);
    readable(&connection);
    assert_eq!(connection.fill().expect("read"), Filled::Read);
    assert!(matches!(connection.fill(), Err(Error::EndedInMessage)));
}

// Requirement: a connection a peer ends after its last message's end ends
// between two messages, and every message that came whole is still taken
// (the doc of `Filled::Ended`) -- a call that asks no answer, sent just
// before its peer goes, is heard. Technique: boundary values -- one whole
// message and the end in one read, and a whole message with a part of the
// next. Oracle: the Varlink specification: each message ends with a NUL.
#[test]
fn a_peer_gone_after_a_whole_message_ends_between_two_and_its_message_is_taken() {
    let (mut connection, mut theirs) = pair(Descriptors::Refused, 64);
    theirs.write_all(b"{\"parameters\":{}}\0").expect("sent");
    drop(theirs);
    readable(&connection);
    assert_eq!(connection.fill().expect("read"), Filled::Read);
    assert_eq!(connection.fill().expect("read"), Filled::Ended);
    assert!(matches!(
        connection
            .received()
            .expect("whole")
            .map(|taken| taken.message),
        Some(Message::Reply(_))
    ));
    assert!(connection.received().expect("whole").is_none());
    let (mut connection, mut theirs) = pair(Descriptors::Refused, 64);
    theirs
        .write_all(b"{\"parameters\":{}}\0{\"par")
        .expect("sent");
    drop(theirs);
    readable(&connection);
    assert_eq!(connection.fill().expect("read"), Filled::Read);
    assert!(matches!(connection.fill(), Err(Error::EndedInMessage)));
}

/// `data` sent on `socket` with `descriptors`, in one write.
fn sent_with(socket: &UnixStream, data: &[u8], descriptors: &[BorrowedFd<'_>]) {
    let count = sendmsg(socket, data, descriptors, SendFlags::NOSIGNAL).expect("sent");
    assert_eq!(count, data.len());
}

#[test]
fn descriptors_where_none_are_taken_end_the_connection() {
    let (mut connection, theirs) = pair(Descriptors::Refused, 64);
    let one = file(b"one");
    sent_with(&theirs, b"{}\0", &[one.as_fd()]);
    readable(&connection);
    assert!(matches!(connection.fill(), Err(Error::Descriptors)));
}

#[test]
fn descriptors_with_no_message_s_first_byte_end_the_connection() {
    let (mut connection, theirs) = pair(Descriptors::Taken, 64);
    sent_with(&theirs, b"{\"par", &[]);
    readable(&connection);
    assert_eq!(connection.fill().expect("read"), Filled::Read);
    let one = file(b"one");
    sent_with(&theirs, b"ameters\":{}}\0", &[one.as_fd()]);
    readable(&connection);
    let error = connection.fill().expect_err("refused");
    assert!(matches!(error, Error::Misplaced));
    assert_eq!(
        error.to_string(),
        "descriptors came with no message's first byte"
    );
}

#[test]
fn more_descriptors_than_wait_at_once_end_the_connection() {
    let (mut connection, theirs) = pair(Descriptors::Taken, 64);
    let one = file(b"one");
    let many = vec![one.as_fd(); 200];
    sent_with(&theirs, b"{}\0", &many);
    readable(&connection);
    assert_eq!(connection.fill().expect("read"), Filled::Read);
    sent_with(&theirs, b"{}\0", &many[..MAX_DESCRIPTORS - 199]);
    readable(&connection);
    let error = connection.fill().expect_err("refused");
    assert_eq!(
        error.to_string(),
        format!("more than {MAX_DESCRIPTORS} descriptors came to wait at once")
    );
}

// Requirement: a service names a connection's caller from its socket
// (decision 0216 amended 2026-12-22). Technique: the descriptor a
// connection lends; oracle: the kernel's credentials of the pair's other
// end (SO_PEERCRED), this process's.
#[test]
fn a_connection_lends_its_socket_to_whoever_asks_the_kernel_who_is_at_the_other_end() {
    let (connection, _theirs) = pair(Descriptors::Refused, 64);
    let credentials =
        atomos_syscall::net::sockopt::socket_peercred(&connection).expect("the kernel's word");
    assert_eq!(credentials.uid, atomos_syscall::process::getuid());
    assert_eq!(credentials.gid, atomos_syscall::process::getgid());
}

#[test]
fn a_connection_whose_peer_is_gone_fails_to_send() {
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    let mut connection = Connection::new(ours, 64, Descriptors::Refused);
    drop(theirs);
    connection.send(&call("a.b.C"), Vec::new());
    let error = connection.flush().expect_err("no peer");
    assert_eq!(error.to_string(), "the connection's socket failed");
    // A failed wait, of no time at all, is a timeout.
    let waited = Duration::ZERO;
    assert_eq!(
        Error::TimedOut(waited).to_string(),
        "no answer came within 0ns"
    );
}

#[test]
fn a_peer_that_hangs_up_with_what_it_was_sent_unread_resets_the_connection() {
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    let mut connection = Connection::new(ours, 64, Descriptors::Refused);
    connection.send(&Call::new("a.b.C", Map::new()).json(), Vec::new());
    assert!(connection.flush().expect("sent"));
    // Closed with our call in its queue: the kernel tells us it was reset.
    drop(theirs);
    let error = connection.fill().expect_err("reset");
    assert!(matches!(
        error,
        Error::Socket(errno) if errno.kind() == std::io::ErrorKind::ConnectionReset
    ));
    assert_eq!(error.to_string(), "the connection's socket failed");
}

// Requirement: an instance started for one connection fails its unit only
// for a fault of its own, never for what its peer sent or left unsent
// (atomos-journal's `per_connection`). Technique: each way a peer ends a
// connection, made against the kernel; oracle: the side the error says.
#[test]
fn what_a_peer_sent_or_left_unsent_is_the_peer_s_and_a_socket_the_program_cannot_use_its_own() {
    use atomos_error::{Side, Sided as _};
    use atomos_syscall_process::Errno;

    let mut peers = Vec::new();
    // Too long.
    let (mut connection, mut theirs) = pair(Descriptors::Refused, 8);
    theirs.write_all(b"123456789").expect("sent");
    readable(&connection);
    peers.push(connection.fill().expect_err("too long"));
    // No message.
    let (mut connection, mut theirs) = pair(Descriptors::Refused, 64);
    theirs.write_all(b"[]\0").expect("sent");
    readable(&connection);
    connection.fill().expect("read");
    peers.push(connection.received().expect_err("no message"));
    // Gone in the middle of one.
    let (mut connection, mut theirs) = pair(Descriptors::Refused, 64);
    theirs.write_all(b"{\"par").expect("sent");
    drop(theirs);
    readable(&connection);
    connection.fill().expect("read");
    peers.push(connection.fill().expect_err("ended in a message"));
    // Descriptors where none are taken.
    let (mut connection, theirs) = pair(Descriptors::Refused, 64);
    let one = file(b"one");
    sent_with(&theirs, b"{}\0", &[one.as_fd()]);
    readable(&connection);
    peers.push(connection.fill().expect_err("descriptors"));
    // Gone with what it was sent unread: the kernel resets the connection.
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    let mut connection = Connection::new(ours, 64, Descriptors::Refused);
    connection.send(&Call::new("a.b.C", Map::new()).json(), Vec::new());
    assert!(connection.flush().expect("sent"));
    drop(theirs);
    peers.push(connection.fill().expect_err("reset"));
    // Gone before it was sent anything: the pipe is broken.
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    let mut connection = Connection::new(ours, 64, Descriptors::Refused);
    drop(theirs);
    connection.send(&call("a.b.C"), Vec::new());
    peers.push(connection.flush().expect_err("broken"));
    peers.extend([
        Error::Ended,
        Error::TimedOut(Duration::ZERO),
        Error::Unexpected("reply"),
        Error::Misplaced,
        Error::TooManyDescriptors,
        Error::DescriptorsCut,
    ]);
    for error in &peers {
        assert_eq!(error.side(), Side::Peer, "{}", atomos_error::said(error));
    }
    // A socket the program could not use: no peer's doing.
    for errno in [Errno::BADF, Errno::NOTSOCK, Errno::NOMEM] {
        assert_eq!(Error::Socket(errno).side(), Side::Own, "{errno:?}");
    }
}
