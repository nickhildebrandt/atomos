// SPDX-License-Identifier: Apache-2.0

//! One command told over a socket of the test's own, to a stand-in that
//! answers as Unbound does, breaks off, or does not answer: what the
//! client wrote, and what it makes of each answer.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::Duration;

use atomos_testkit::timeout::Timeout;
use atomos_unbound_control::command::{self, Command, Data, Record};
use atomos_unbound_control::reply::{MOST, Malformed, Reply};
use atomos_unbound_control::{Error, tell};

/// What a stand-in does with the one connection it accepts.
enum Answering {
    /// Reads the request through its line's end, writes this and closes.
    With(Vec<u8>),
    /// Reads one byte of the request and closes, the rest unread.
    Reset,
    /// Reads the request and holds the connection open without a word,
    /// until the client is gone.
    Silent,
    /// Writes this, then holds the connection open until the client is
    /// gone.
    Flooding(Vec<u8>),
    /// Reads nothing at all, and holds the connection open until it is
    /// told to end.
    Deaf(std::sync::mpsc::Receiver<()>),
}

/// A stand-in listening on a socket in a directory of the test's own, which
/// accepts one connection and answers it as `answering` says: the socket,
/// the directory that holds it, and what the stand-in read.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn stand_in(
    answering: Answering,
) -> (PathBuf, tempfile::TempDir, std::thread::JoinHandle<Vec<u8>>) {
    // Shallow: a socket's address holds 108 bytes, which the coverage
    // stage's target directory is deeper than (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("unbound-control")
        .expect("a directory of the test's own");
    let socket = directory.path().join("control");
    let listener = UnixListener::bind(&socket).expect("a socket of the test's own");
    let serving = std::thread::spawn(move || {
        let (mut stream, _) = UnixListener::accept(&listener).expect("the client's connection");
        let mut read = Vec::new();
        let mut byte = [0];
        match &answering {
            Answering::Deaf(_) => {}
            Answering::Reset => {
                stream.read_exact(&mut byte).expect("a byte of the request");
                read.push(byte[0]);
            }
            // Through the request's end -- its line's, or for records the
            // end of the transmission's -- or until the client closed its
            // end.
            Answering::With(_) | Answering::Silent | Answering::Flooding(_) => {
                while !ended(&read) && stream.read(&mut byte).is_ok_and(|read| read == 1) {
                    read.push(byte[0]);
                }
            }
        }
        match answering {
            Answering::With(answer) => stream.write_all(&answer).expect("the answer written"),
            Answering::Flooding(answer) => {
                stream.write_all(&answer).expect("the answer written");
                // Until the client closes its end.
                let _ = stream.read(&mut byte);
            }
            Answering::Silent => {
                let _ = stream.read(&mut byte);
            }
            Answering::Deaf(ended) => {
                let _ = ended.recv();
            }
            Answering::Reset => {}
        }
        read
    });
    (socket, directory, serving)
}

/// Whether `read` is a whole request: a command's line, and for a command
/// that carries records, the line of the end of the transmission.
fn ended(read: &[u8]) -> bool {
    if read.starts_with(b"UBCT1 local_datas") {
        read.ends_with(b"\n\x04\n")
    } else {
        read.ends_with(b"\n")
    }
}

fn reload() -> Command {
    Command::AuthZoneReload("urlhaus.threats.atomos.ts13.de".parse().expect("a name"))
}

/// How long a stand-in on this machine is given to answer.
fn long() -> Duration {
    Timeout::Answer.duration()
}

/// Verifies: REQ-UNBOUND-1, REQ-UNBOUND-2. Technique: partition. Oracle: specification.
#[test]
fn a_command_is_written_whole_and_unbound_s_answer_is_its_reply() {
    for (answer, wanted) in [
        (&b"ok\n"[..], Reply::Done),
        (
            b"error no auth-zone urlhaus.threats.atomos.ts13.de\n",
            Reply::Refused("error no auth-zone urlhaus.threats.atomos.ts13.de\n".to_owned()),
        ),
        (
            b"zone urlhaus.threats.atomos.ts13.de has no contents\n",
            Reply::Said("zone urlhaus.threats.atomos.ts13.de has no contents\n".to_owned()),
        ),
    ] {
        let (socket, _directory, serving) = stand_in(Answering::With(answer.to_vec()));
        assert_eq!(tell(&socket, &reload(), long()).expect("an answer"), wanted);
        assert_eq!(
            serving.join().expect("the stand-in"),
            command::request(&reload())
        );
    }
}

/// Verifies: REQ-UNBOUND-3, REQ-UNBOUND-22. Technique: partition. Oracle:
/// specification. Nothing at all is the answer of a list of zones Unbound
/// holds none of, and no answer to any other command.
#[test]
fn nothing_said_is_an_empty_list_of_zones_and_no_answer_to_another_command() {
    let (socket, _directory, serving) = stand_in(Answering::With(Vec::new()));
    assert_eq!(
        tell(&socket, &Command::ListAuthZones, long()).expect("an answer"),
        Reply::Said(String::new())
    );
    assert_eq!(
        serving.join().expect("the stand-in"),
        b"UBCT1 list_auth_zones\n"
    );
    let (socket, _directory, serving) = stand_in(Answering::With(Vec::new()));
    let error = tell(&socket, &Command::Status, long()).expect_err("no answer");
    assert!(
        matches!(error, Error::Malformed(Malformed::Empty)),
        "{}",
        atomos_error::said(&error)
    );
    serving.join().expect("the stand-in");
}

/// Verifies: REQ-UNBOUND-3. Technique: fault-injection. Oracle: specification.
#[test]
fn a_socket_nobody_listens_on_is_not_reached() {
    // Shallow: a socket's address holds 108 bytes, which the coverage
    // stage's target directory is deeper than (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("unbound-control")
        .expect("a directory of the test's own");
    let socket = directory.path().join("control");
    let error = tell(&socket, &reload(), long()).expect_err("nobody listens");
    assert!(
        matches!(&error, Error::Unreachable { socket: named, source }
            if *named == socket && source.kind() == std::io::ErrorKind::NotFound),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        format!(
            "Unbound's control socket {} could not be reached",
            socket.display()
        )
    );
}

/// Verifies: REQ-UNBOUND-3. Technique: boundary, fault-injection. Oracle: specification.
#[test]
fn an_answer_not_ended_within_the_time_given_is_unanswered() {
    let (socket, _directory, serving) = stand_in(Answering::Silent);
    let within = Duration::from_millis(200);
    let error = tell(&socket, &reload(), within).expect_err("no answer");
    assert!(matches!(error, Error::Unanswered { within: given } if given == within));
    assert_eq!(error.to_string(), "Unbound did not answer within 200 ms");
    // The request was written all the same; the client closed its end.
    assert_eq!(
        serving.join().expect("the stand-in"),
        command::request(&reload())
    );
    // No time at all: refused before anything is written.
    let (socket, _directory, serving) = stand_in(Answering::Silent);
    assert!(matches!(
        tell(&socket, &reload(), Duration::ZERO),
        Err(Error::Unanswered { within }) if within.is_zero()
    ));
    // The stand-in read the client's end closed with nothing written.
    assert_eq!(serving.join().expect("the stand-in"), b"");
}

/// Verifies: REQ-UNBOUND-3. Technique: fault-injection. Oracle: specification.
#[test]
fn an_exchange_broken_off_is_said_broken() {
    let (socket, _directory, serving) = stand_in(Answering::Reset);
    let error = tell(&socket, &reload(), long()).expect_err("broken off");
    assert!(
        matches!(&error, Error::Broken(source) if source.kind() == std::io::ErrorKind::ConnectionReset),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.to_string(), "the exchange with Unbound broke off");
    assert_eq!(serving.join().expect("the stand-in"), b"U");
}

/// Verifies: REQ-UNBOUND-3. Technique: boundary, fault-injection. Oracle: specification.
#[test]
fn an_answer_past_the_most_read_is_refused_without_waiting_for_its_end() {
    // More than the most, and the connection held open: the client stops
    // reading past the bound rather than wait for Unbound to close it.
    let (socket, _directory, serving) = stand_in(Answering::Flooding(vec![b'a'; MOST + 4096]));
    let error = tell(&socket, &reload(), long()).expect_err("too long");
    assert!(
        matches!(error, Error::Malformed(Malformed::TooLong)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.to_string(), "Unbound's answer could not be read");
    serving.join().expect("the stand-in");
    // Nothing at all: Unbound closes on a request it does not read.
    let (socket, _directory, serving) = stand_in(Answering::With(Vec::new()));
    assert!(matches!(
        tell(&socket, &reload(), long()),
        Err(Error::Malformed(Malformed::Empty))
    ));
    serving.join().expect("the stand-in");
}

/// Verifies: REQ-UNBOUND-1, REQ-UNBOUND-2. Technique: partition. Oracle: specification.
#[test]
fn records_are_sent_whole_and_done_only_where_unbound_took_every_one() {
    let name: atomos_dns::name::Name = "laptop.lan.example".parse().expect("a name");
    let added = Command::LocalDatas(vec![
        Record {
            name: name.clone(),
            ttl: 60,
            data: Data::A("192.168.10.23".parse().expect("an address")),
        },
        Record {
            name: "23.10.168.192.in-addr.arpa".parse().expect("a name"),
            ttl: 60,
            data: Data::Ptr(name),
        },
    ]);
    for (answer, wanted) in [
        (&b"added 2 datas\n"[..], Reply::Done),
        (
            ADDED_ONE_OF_TWO,
            Reply::Refused(String::from_utf8(ADDED_ONE_OF_TWO.to_vec()).expect("text")),
        ),
    ] {
        let (socket, _directory, serving) = stand_in(Answering::With(answer.to_vec()));
        assert_eq!(tell(&socket, &added, long()).expect("an answer"), wanted);
        assert_eq!(
            serving.join().expect("the stand-in"),
            command::request(&added)
        );
    }
}

/// What Unbound 1.26 answers `local_datas` whose second record it cannot
/// read (`daemon/remote.c`, `check_RR_syntax`).
const ADDED_ONE_OF_TWO: &[u8] = b"error parsing local-data at 2 \
    '23.10.168.192.in-addr.arpa. 60 IN PTR': Syntax error, could not parse the RR's rdata\n\
    added 1 datas\n";

/// Verifies: REQ-UNBOUND-3. Technique: boundary, fault-injection. Oracle: specification.
#[test]
fn records_unbound_does_not_take_in_within_the_time_given_are_unanswered() {
    // More records than a socket's buffer holds, to a stand-in that reads
    // none: the write waits, and ends with the time given.
    let record = Record {
        name: "laptop.lan.example".parse().expect("a name"),
        ttl: 60,
        data: Data::A("192.168.10.23".parse().expect("an address")),
    };
    let flood = Command::LocalDatas(vec![record; 40_000]);
    assert!(command::request(&flood).len() > 1 << 20);
    let (ended, deaf) = std::sync::mpsc::channel();
    let (socket, _directory, serving) = stand_in(Answering::Deaf(deaf));
    let within = Duration::from_millis(200);
    let error = tell(&socket, &flood, within).expect_err("not taken in");
    assert!(
        matches!(error, Error::Unanswered { within: given } if given == within),
        "{}",
        atomos_error::said(&error)
    );
    ended.send(()).expect("told to end");
    assert_eq!(serving.join().expect("the stand-in"), b"");
}

/// Verifies: REQ-UNBOUND-3. Technique: boundary. Oracle: specification.
#[test]
fn a_time_too_long_to_reach_bounds_each_step_by_itself() {
    let (socket, _directory, serving) = stand_in(Answering::With(b"ok\n".to_vec()));
    assert_eq!(
        tell(&socket, &reload(), Duration::MAX).expect("an answer"),
        Reply::Done
    );
    assert_eq!(
        serving.join().expect("the stand-in"),
        command::request(&reload())
    );
}
