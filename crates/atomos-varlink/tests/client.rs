// SPDX-License-Identifier: Apache-2.0

//! The client against a server thread of the test's own: a call answered,
//! further replies to a call that asked for more, descriptors both ways,
//! and every wait bounded -- a service that does not answer is a timeout,
//! one that ends the connection is said so, and one that calls back is
//! refused.

use std::fs::File;
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use atomos_json::{Map, Value, json};
use atomos_syscall::event::PollFlags;
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::connection::{Connection, Descriptors, Error, Filled, Received};
use atomos_varlink::message::{Call, Message, Reply};

/// The next message on the server's side, waiting as it must.
fn next(connection: &mut Connection) -> Option<Received> {
    loop {
        if let Some(received) = connection.received().expect("read") {
            return Some(received);
        }
        match connection.fill().expect("filled") {
            Filled::Ended => return None,
            Filled::Read => {}
            Filled::Waiting => thread::yield_now(),
        }
    }
}

/// How a test's server answers a call and the descriptors it came with.
type Answering = fn(&Call, Vec<OwnedFd>) -> Vec<(Reply, Vec<OwnedFd>)>;

/// A server on the other end of a pair that answers each call with
/// `answer`, until the client is gone.
fn served(answer: Answering) -> Client {
    let (client, server) = UnixStream::pair().expect("a socket pair");
    thread::spawn(move || {
        let mut connection = Connection::new(server, 1 << 16, Descriptors::Taken);
        while let Some(received) = next(&mut connection) {
            let Message::Call(call) = received.message else {
                panic!("a reply came to the server");
            };
            for (reply, descriptors) in answer(&call, received.descriptors) {
                connection.send(&reply.json(), descriptors);
            }
            while !connection.flush().expect("sent") {
                thread::yield_now();
            }
        }
    });
    Client::over(client, 1 << 16)
}

fn object(value: Value) -> Map<String, Value> {
    let Value::Object(object) = value else {
        panic!("an object");
    };
    object
}

#[test]
fn a_call_is_answered_and_further_replies_come_where_more_was_asked() {
    let mut client = served(|call, _| {
        let count = call.parameters["count"].as_u64().expect("a count");
        (0..count)
            .map(|index| {
                let mut reply = Reply::new(object(json!({ "index": index })));
                reply.continues = index + 1 < count;
                (reply, Vec::new())
            })
            .collect()
    });
    let within = Timeout::Answer.duration();
    let mut call = Call::new("org.example.Thing.Count", object(json!({"count": 3})));
    call.more = true;
    let first = client.call(&call, Vec::new(), within).expect("answered");
    assert_eq!(first.reply.parameters["index"], 0);
    assert!(first.reply.continues);
    assert!(client.receive(within).expect("the second").reply.continues);
    let last = client.receive(within).expect("the last");
    assert_eq!(last.reply.parameters["index"], 2);
    assert!(!last.reply.continues);
}

/// A call that carries a secret is sent from the secret memory it was
/// written into, and reaches the service as the call it is: the service's
/// reply names the method and the secret's length it read (the oracle is
/// the call written).
#[test]
fn a_call_with_a_secret_is_sent_as_the_call_it_is() {
    let mut client = served(|call, _| {
        let answer = call.parameters["answer"].as_str().expect("a string");
        vec![(
            Reply::new(object(
                json!({ "method": call.method, "length": answer.len() }),
            )),
            Vec::new(),
        )]
    });
    let within = Timeout::Answer.duration();
    let frame = atomos_varlink::message::secret_call(
        "org.example.Thing.Answer",
        "answer",
        "a \"quoted\" secret",
    );
    client.send_secret(frame, within).expect("sent");
    let reply = client.receive(within).expect("answered").reply;
    assert_eq!(reply.parameters["method"], "org.example.Thing.Answer");
    assert_eq!(reply.parameters["length"], 17);
}

/// Boundary value: the bytes received count each reply as it was on the
/// wire, its NUL among them, white space a service padded it with too --
/// not as it reads.
#[test]
fn the_bytes_received_are_the_replies_as_they_came() {
    let (client, mut server) = UnixStream::pair().expect("a socket pair");
    let mut client = Client::over(client, 1 << 16);
    assert_eq!(client.received_bytes(), 0);
    let padded = format!("{{\"parameters\":{{}}{}}}\0", " ".repeat(1000));
    server
        .write_all(format!("{{\"parameters\":{{}}}}\0{padded}").as_bytes())
        .expect("written");
    let within = Timeout::Answer.duration();
    client.receive(within).expect("the first");
    assert_eq!(client.received_bytes(), 18);
    client.receive(within).expect("the padded");
    assert_eq!(client.received_bytes(), 18 + padded.len() as u64);
}

#[test]
fn descriptors_go_with_a_call_and_come_back_with_its_reply() {
    let mut client = served(|_, descriptors| {
        // The file handed in is written to, and handed back.
        let mut file = File::from(descriptors.into_iter().next().expect("one"));
        file.write_all(b"written by the server").expect("written");
        vec![(Reply::new(Map::new()), vec![OwnedFd::from(file)])]
    });
    let file = tempfile::tempfile().expect("a file");
    let answer = client
        .call(
            &Call::new("org.example.Thing.Write", Map::new()),
            vec![file.as_fd().try_clone_to_owned().expect("a copy")],
            Timeout::Answer.duration(),
        )
        .expect("answered");
    let mut back = File::from(answer.descriptors.into_iter().next().expect("one back"));
    back.rewind().expect("rewound");
    let mut written = String::new();
    back.read_to_string(&mut written).expect("read");
    assert_eq!(written, "written by the server");
}

#[test]
fn a_service_that_does_not_answer_is_a_timeout() {
    let mut client = served(|_, _| Vec::new());
    let error = client
        .call(
            &Call::new("org.example.Thing.Silent", Map::new()),
            Vec::new(),
            Duration::ZERO,
        )
        .expect_err("no answer");
    assert!(matches!(error, Error::TimedOut(_)));
    assert_eq!(error.to_string(), "no answer came within 0ns");
}

#[test]
fn a_call_the_service_does_not_take_is_a_timeout_of_the_time_it_was_given() {
    // A peer that reads nothing: a call larger than the socket's buffer
    // waits for room, and the wait ends with the time the call was given.
    let (client, _service) = UnixStream::pair().expect("a socket pair");
    let mut client = Client::over(client, 64);
    let within = Duration::from_millis(50);
    let error = client
        .send(
            &Call::new(
                "org.example.Thing.Large",
                json!({ "filler": "x".repeat(1 << 22) })
                    .as_object()
                    .cloned()
                    .expect("an object"),
            ),
            Vec::new(),
            within,
        )
        .expect_err("no room");
    assert!(matches!(error, Error::TimedOut(waited) if waited == within));
    assert_eq!(error.to_string(), "no answer came within 50ms");
}

/// Verifies: REQ-BUS-84. Technique: boundary -- a call whose send takes
/// most of its time. Oracle: decision 0136 point 2 -- a call has one
/// deadline for its send and its answer together, never one each.
#[test]
fn a_call_s_send_and_answer_share_one_deadline() {
    let (client, mut service) = UnixStream::pair().expect("a socket pair");
    let mut client = Client::over(client, 64);
    // Long against a loaded machine's wakeups: one deadline ends the call
    // at it, two would end it a pause later.
    let within = Duration::from_secs(7);
    let pause = within * 3 / 4;
    // A service that reads the call only after most of the time, and never
    // answers.
    let reading = thread::spawn(move || {
        let (_never, quiet) = std::sync::mpsc::channel::<()>();
        let _ = quiet.recv_timeout(pause);
        let mut drained = vec![0; 1 << 16];
        while service.read(&mut drained).is_ok_and(|read| read > 0) {}
    });
    let started = Instant::now();
    let error = client
        .call(
            &Call::new(
                "org.example.Thing.Large",
                json!({ "filler": "x".repeat(1 << 22) })
                    .as_object()
                    .cloned()
                    .expect("an object"),
            ),
            Vec::new(),
            within,
        )
        .expect_err("no answer");
    let took = started.elapsed();
    assert!(
        matches!(error, Error::TimedOut(waited) if waited == within),
        "{}",
        atomos_error::said(&error)
    );
    assert!(took < within + pause, "took {took:?}, two deadlines' worth");
    drop(client);
    reading.join().expect("the service");
}

#[test]
fn a_service_that_ends_the_connection_is_said_so() {
    let (client, server) = UnixStream::pair().expect("a socket pair");
    drop(server);
    let mut client = Client::over(client, 64);
    let error = client
        .receive(Timeout::Answer.duration())
        .expect_err("ended");
    assert_eq!(error.to_string(), "the peer ended the connection");
}

/// A service that answers before the call comes -- the refusal of a
/// caller it will not take -- and ends the connection without waiting for
/// it: the call finds the connection ended, and its answer is the one the
/// service left. One that ended without a word is the socket's failure,
/// as it was.
#[test]
fn an_answer_left_before_the_end_is_the_call_s_answer() {
    let call = Call::new("org.example.Status", Map::new());
    let within = Timeout::Answer.duration();
    let (client, server) = UnixStream::pair().expect("a socket pair");
    let mut serving = Connection::new(server, 1 << 16, Descriptors::Taken);
    let mut refusal = Reply::new(Map::new());
    refusal.error = Some("org.varlink.service.PermissionDenied".to_owned());
    serving.send(&refusal.json(), Vec::new());
    assert!(serving.flush().expect("sent"));
    drop(serving);
    let answer = Client::over(client, 1 << 16)
        .call(&call, Vec::new(), within)
        .expect("answered");
    assert_eq!(
        answer.reply.error.as_deref(),
        Some("org.varlink.service.PermissionDenied")
    );
    let (client, server) = UnixStream::pair().expect("a socket pair");
    drop(server);
    let error = Client::over(client, 1 << 16)
        .call(&call, Vec::new(), within)
        .expect_err("ended");
    assert!(
        matches!(error, Error::Socket(errno) if errno == Errno::PIPE),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_call_where_a_reply_was_awaited_is_refused() {
    let (client, mut server) = UnixStream::pair().expect("a socket pair");
    let mut call = Call::new("org.example.Thing.Back", Map::new()).json();
    call.push(0);
    server.write_all(&call).expect("sent");
    let mut client = Client::over(client, 64);
    let error = client
        .receive(Timeout::Answer.duration())
        .expect_err("refused");
    assert_eq!(error.to_string(), "a call came where none is answered");
}

#[test]
fn a_service_not_there_cannot_be_connected_to() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-varlink-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    // Through the directory's open descriptor, as its own path may be
    // longer than a socket's address holds where the checkout lies deep.
    let open = File::open(directory.path()).expect("the directory");
    let place = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&open));
    let error = Client::connect(
        &Path::new(&place).join("absent"),
        64,
        Timeout::Answer.duration(),
    )
    .expect_err("absent");
    assert_eq!(error.to_string(), "the connection's socket failed");
    // And one that is there can; within no time it is timed out unasked,
    // and a bound past the clock is the socket's refusal, never a panic.
    let path = Path::new(&place).join("there");
    let _listening = UnixListener::bind(&path).expect("bound");
    Client::connect(&path, 64, Timeout::Answer.duration()).expect("connected");
    assert!(matches!(
        atomos_varlink::client::connected(&path, Duration::ZERO),
        Err(Error::TimedOut(within)) if within.is_zero()
    ));
    assert!(matches!(
        atomos_varlink::client::connected(&path, Duration::MAX),
        Err(Error::Socket(atomos_syscall_process::Errno::INVAL))
    ));
}

#[test]
fn an_upgraded_connection_carries_another_protocol_from_the_reply_on() {
    // A service that answers a call to upgrade, then speaks bytes of its
    // own: the client takes them after the reply, those it read with the
    // reply among them.
    let (client, server) = UnixStream::pair().expect("a socket pair");
    let service = thread::spawn(move || {
        let mut connection = Connection::new(server, 1 << 16, Descriptors::Taken);
        let received = next(&mut connection).expect("a call");
        let Message::Call(call) = received.message else {
            panic!("a reply came to the server");
        };
        assert!(call.upgrade);
        connection.send(&Reply::new(Map::new()).json(), Vec::new());
        while !connection.flush().expect("sent") {
            thread::yield_now();
        }
        let (mut stream, read) = connection.upgraded();
        assert_eq!(read, b"", "nothing came after the call");
        stream.write_all(b"\0raw").expect("sent");
    });
    let mut client = Client::over(client, 1 << 16);
    let mut call = Call::new("org.example.Upgrade", Map::new());
    call.upgrade = true;
    let answer = client
        .call(&call, Vec::new(), Timeout::Answer.duration())
        .expect("answered");
    assert_eq!(answer.reply.error, None);
    service.join().expect("served");
    let (mut stream, mut rest) = client.upgraded();
    stream.read_to_end(&mut rest).expect("read");
    assert_eq!(rest, b"\0raw", "the service's own bytes, a NUL among them");
}

#[test]
fn a_service_upgraded_keeps_what_came_after_the_call() {
    // A client that sends its first bytes of the other protocol in the
    // same write as the call.
    let (mut client, server) = UnixStream::pair().expect("a socket pair");
    let mut call = Call::new("org.example.Upgrade", Map::new());
    call.upgrade = true;
    let mut sent = call.json();
    sent.push(0);
    sent.extend_from_slice(b"first");
    client.write_all(&sent).expect("sent");
    let mut connection = Connection::new(server, 1 << 16, Descriptors::Taken);
    let received = next(&mut connection).expect("a call");
    assert!(matches!(received.message, Message::Call(call) if call.upgrade));
    let (_, read) = connection.upgraded();
    assert_eq!(read, b"first");
}

/// Technique: boundary, a deadline already passed and a socket ready at
/// once (CONTRIBUTING.md §5d rule 38: every wait bounded). Oracle:
/// specification, the one bounded wait of a Varlink peer's socket says a
/// wait past its deadline as the time it was given, and a socket ready as
/// ready -- for a socket a client or service took over from Varlink, too.
#[test]
fn a_wait_past_its_deadline_is_a_timeout_of_the_time_it_was_given() {
    let (ours, _theirs) = UnixStream::pair().expect("a socket pair");
    let late = atomos_varlink::client::ready(
        ours.as_fd(),
        PollFlags::IN,
        Instant::now(),
        Duration::from_secs(7),
    )
    .expect_err("nothing came");
    assert!(
        matches!(late, Error::TimedOut(within) if within == Duration::from_secs(7)),
        "{late:?}"
    );
    atomos_varlink::client::ready(&ours, PollFlags::OUT, Instant::now(), Duration::ZERO)
        .expect("writable at once");
}
