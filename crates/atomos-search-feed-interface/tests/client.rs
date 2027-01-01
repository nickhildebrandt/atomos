// SPDX-License-Identifier: Apache-2.0

//! The client of the feed against the interface's description and against
//! a service of the test's own that answers as it is told: each answer a
//! refusal by its name, a reply that is no grant as none, the frames that
//! follow a grant in the very bytes of its reply, a frame no group gives
//! and a feed ended. The service's own answers are atomos-search-feed's
//! tests/exchange.rs and tests/relay.rs; a grant served whole, its feed
//! followed by the person's index, is atomos-search-feed's
//! tests/namespaced.rs and tests/followed.rs.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

use atomos_error::{Side, Sided as _};
use atomos_search_feed_interface::client::{Feed, requested};
use atomos_search_feed_interface::refusal::Refusal;
use atomos_search_feed_interface::{BATCH, DEFINITION, Error, GRANT, INTERFACE, frame};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::connection;

/// The file or directory at `path`, opened for reading.
fn opened(path: &Path) -> OwnedFd {
    OwnedFd::from(fs::File::open(path).expect("the file"))
}

/// A service of the test's own on the socket `feed` in `directory`: it
/// reads the call up to its NUL -- the descriptors beside it closed
/// unread -- answers `answer`, and then does what `then` does with the
/// connection.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn answering(
    directory: &Path,
    answer: Vec<u8>,
    then: impl FnOnce(UnixStream) + Send + 'static,
) -> (PathBuf, JoinHandle<()>) {
    let path = directory.join("feed");
    let listener = UnixListener::bind(&path).expect("listening");
    let answering = std::thread::spawn(move || {
        let (mut connection, _) = listener.accept().expect("a connection");
        let mut byte = [1_u8; 1];
        while byte != [0] {
            connection.read_exact(&mut byte).expect("the call");
        }
        connection.write_all(&answer).expect("answered");
        then(connection);
    });
    (path, answering)
}

/// Whether `socket` becomes readable within [`Timeout::Answer`].
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn readable(socket: &impl std::os::fd::AsFd) -> bool {
    let patience = Timeout::Answer.duration();
    let patience = Timespec {
        tv_sec: i64::try_from(patience.as_secs()).expect("seconds"),
        tv_nsec: 0,
    };
    let mut ready = [PollFd::new(socket, PollFlags::IN)];
    atomos_syscall::event::poll(&mut ready, Some(&patience)).expect("polled") == 1
}

/// Every refusal the client reads, with its parameters by name.
fn refusals() -> [Refusal; 12] {
    [
        Refusal::NoHome { passed: 0 },
        Refusal::ExpectedUpgrade,
        Refusal::NoDirectory,
        Refusal::Foreign { owner: 0, peer: 0 },
        Refusal::NoMountRoot,
        Refusal::Unmounted {
            device: "0:0".to_owned(),
        },
        Refusal::Part { root: "/".into() },
        Refusal::NotAHome {
            kind: "vfat".into(),
            origin: "/dev/sdb1".into(),
        },
        Refusal::Elsewhere { point: "/".into() },
        Refusal::Unexamined(atomos_syscall_process::Errno::NOTCONN),
        Refusal::MountsUnreadable,
        Refusal::Kernel(atomos_syscall_process::Errno::PERM),
    ]
}

/// The errors the description declares, each with its parameters' names
/// in their order: `error Name (a: int, b: string)`.
fn declared_errors() -> Vec<(String, Vec<String>)> {
    DEFINITION
        .description()
        .lines()
        .filter_map(|line| line.strip_prefix("error "))
        .map(|declaration| {
            let (name, parameters) = declaration.split_once(" (").expect("an error's parameters");
            let names = parameters
                .trim_end_matches(')')
                .split(", ")
                .filter(|parameter| !parameter.is_empty())
                .map(|parameter| {
                    parameter
                        .split_once(':')
                        .expect("a typed parameter")
                        .0
                        .to_owned()
                })
                .collect();
            (format!("{INTERFACE}.{name}"), names)
        })
        .collect()
}

/// Verifies: REQ-PERM-71, REQ-PERM-72. Technique: partition, every error
/// the interface declares. Oracle: specification, the interface's description
/// (`data/de.ts13.atomos.SearchFeed.varlink`): its errors are exactly the
/// refusals written, each written with the parameters it declares and read
/// back as itself.
#[test]
fn the_refusals_written_are_the_errors_the_description_declares_and_read_back() {
    assert_eq!(INTERFACE, "de.ts13.atomos.SearchFeed");
    assert_eq!(GRANT, format!("{INTERFACE}.Grant"));
    let description = DEFINITION.description();
    assert!(description.contains("interface de.ts13.atomos.SearchFeed\n"));
    assert!(description.contains("method Grant() -> (datasets: []string)\n"));
    let written: Vec<(String, Vec<String>)> = refusals()
        .iter()
        .map(|refusal| {
            let reply = refusal.reply();
            assert_eq!(Refusal::of(&reply), *refusal);
            (
                reply.error.clone().expect("a failed reply"),
                reply.parameters.keys().cloned().collect(),
            )
        })
        .collect();
    let mut declared = declared_errors();
    for (_, names) in &mut declared {
        names.sort();
    }
    assert_eq!(written, declared);
}

/// Verifies: REQ-PERM-71. Technique: syntax, the interface's description
/// whole. Oracle: reference implementation, systemd's `varlinkctl
/// validate-idl`: the description that declares the grant and its typed
/// refusals is valid Varlink.
#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
fn systemd_s_varlinkctl_finds_the_interface_s_description_valid() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/de.ts13.atomos.SearchFeed.varlink");
    // The image's varlinkctl, Debian's pinned (decision 0077).
    let pinned = atomos_testkit::oracle::words("varlinkctl");
    let output = Run::new(&pinned[0])
        .args(&pinned[1..])
        .args(["validate-idl", path.to_str().expect("a path")])
        .timeout(Timeout::Answer)
        .output()
        .expect("unshare ran");
    assert!(output.status.success(), "{output:?}");
}

/// Verifies: REQ-PERM-71. Technique: fault-injection, no service at the
/// socket. Oracle: specification, no feed without a grant: a service that
/// cannot be reached is the typed error that says so, never a feed.
#[test]
fn a_service_that_is_not_there_is_said() {
    let place = atomos_testkit::shallow::directory("search-feed-client")
        .expect("a directory of the test's own");
    let unreachable =
        requested(&place.path().join("none"), &opened(place.path())).expect_err("no service");
    assert!(
        matches!(unreachable, Error::Unreachable { .. }),
        "{unreachable:?}"
    );
    assert!(atomos_error::said(&unreachable).contains("cannot be reached"));
}

/// Verifies: REQ-PERM-71. Technique: syntax, each way a reply falls short
/// of a grant, and fault-injection, a service gone before it answers.
/// Oracle: specification, the interface's `Grant` reply: only one that
/// names the datasets is a grant, an error of another interface's is read
/// as that error, and every other reply is refused typed.
#[test]
fn only_a_reply_that_names_the_datasets_is_a_grant() {
    let place = atomos_testkit::shallow::directory("search-feed-client")
        .expect("a directory of the test's own");
    // Words that merely begin as a feed's once did are no reply at all.
    for (answer, expected) in [
        (&b"feed\0"[..], "no message"),
        (b"{\"parameters\":{}}\0", "no datasets"),
        (b"{\"parameters\":{\"datasets\":[1]}}\0", "no names"),
        (b"{\"parameters\":{\"datasets\":\"child\"}}\0", "no list"),
        (
            b"{\"error\":\"org.example.Refused\",\"parameters\":{}}\0",
            "another's",
        ),
    ] {
        let (path, answered) = answering(place.path(), answer.to_vec(), drop);
        let refused = requested(&path, &opened(place.path())).expect_err(expected);
        match expected {
            "no message" => assert!(matches!(refused, Error::Varlink(_)), "{refused:?}"),
            "another's" => assert!(
                matches!(&refused, Error::Refused(Refusal::Other { error }) if error == "org.example.Refused"),
                "{refused:?}"
            ),
            _ => assert!(matches!(refused, Error::Answer), "{expected}: {refused:?}"),
        }
        answered.join().expect("answered");
        fs::remove_file(&path).expect("removed");
    }
    // A service gone before it answers.
    let (path, answered) = answering(place.path(), Vec::new(), drop);
    let ended = requested(&path, &opened(place.path())).expect_err("gone");
    assert!(
        matches!(ended, Error::Varlink(connection::Error::Ended)),
        "{ended:?}"
    );
    answered.join().expect("ended");
}

/// Verifies: REQ-PERM-75. Technique: scenario, a frame split across the
/// grant's reply and the bytes after it. Oracle: specification, the feed's
/// framing: every frame relayed is read whole, in order, from the first
/// byte after the reply on, and an empty frame ends the batch.
#[test]
fn the_frames_that_follow_a_grant_are_read_from_the_bytes_of_its_reply_on() {
    // A service that sends the first half of a frame in the reply's own
    // write: the session keeps what Varlink read past the reply.
    let place = atomos_testkit::shallow::directory("search-feed-client")
        .expect("a directory of the test's own");
    let mut answer = b"{\"parameters\":{\"datasets\":[\"child\"]}}\0".to_vec();
    answer.extend(3_u32.to_le_bytes());
    answer.extend(b"o");
    let (path, granting) = answering(place.path(), answer, |mut connection| {
        let mut asked = [0_u8; 1];
        connection.read_exact(&mut asked).expect("asked");
        assert_eq!(&asked, b"?");
        let mut rest = b"ne".to_vec();
        rest.extend(3_u32.to_le_bytes());
        rest.extend(b"two");
        rest.extend(0_u32.to_le_bytes());
        connection.write_all(&rest).expect("sent");
        connection.read_exact(&mut asked).expect("asked");
        // Then it ends.
    });
    let granted = requested(&path, &opened(place.path())).expect("a feed");
    assert_eq!(granted.datasets, ["child"]);
    let mut feed = granted.feed;
    assert_eq!(
        feed.waiting().expect("frames"),
        [b"one".to_vec(), b"two".to_vec()]
    );
    let ended = feed.waiting().expect_err("ended");
    assert!(matches!(ended, Error::Ended), "{ended:?}");
    granting.join().expect("granted");
}

/// Verifies: REQ-NAMESPACE-6. Technique: partition, the interface's name,
/// its errors and its socket. Oracle: specification, decision 0319's
/// names.
#[test]
fn every_interface_atomos_serves_is_named_within_its_namespace_at_its_socket() {
    assert_eq!(
        atomos_search_feed_interface::DEFINITION.name(),
        "de.ts13.atomos.SearchFeed"
    );
    assert_eq!(
        atomos_search_feed_interface::INTERFACE,
        "de.ts13.atomos.SearchFeed"
    );
    assert_eq!(
        atomos_search_feed_interface::SOCKET,
        "/run/atomos-search-feed/de.ts13.atomos.SearchFeed"
    );
    assert_eq!(
        atomos_search_feed_interface::GRANT,
        "de.ts13.atomos.SearchFeed.Grant"
    );
}

/// Verifies: REQ-PERM-75. Technique: boundary, a frame one byte longer
/// than a batch, and fault-injection, a far side gone, ended or reset.
/// Oracle: specification, the feed's framing: no frame is read past a
/// batch, part of a frame is no frame yet, and each end is said typed.
#[test]
fn a_frame_longer_than_a_batch_or_a_feed_ended_is_said() {
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    let too_long = u32::try_from(BATCH + 1).expect("short");
    theirs.write_all(&too_long.to_le_bytes()).expect("sent");
    let refused = Feed::new(ours).waiting().expect_err("too long");
    assert!(
        matches!(refused, Error::Frame { length } if length == BATCH + 1),
        "{refused:?}"
    );
    // One the far side no longer reads, and one that ends. The far side
    // gone is shut, then closed: a child another test of this program forks
    // holds a copy of every descriptor until it executes its program, and a
    // copy keeps the far side open; shutdown(2) ends it whatever holds one.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    theirs.shutdown(Shutdown::Both).expect("shut");
    drop(theirs);
    let unsent = Feed::new(ours).waiting().expect_err("gone");
    assert!(matches!(unsent, Error::Framing(_)), "{unsent:?}");
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    theirs.shutdown(Shutdown::Write).expect("shut");
    let ended = Feed::new(ours).waiting().expect_err("ended");
    assert!(matches!(ended, Error::Ended), "{ended:?}");
    // One whose service ends with the ask unread: the kernel says the
    // connection reset, and the read fails.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let dying = std::thread::spawn(move || assert!(readable(&theirs)));
    let reset = Feed::new(ours).waiting().expect_err("reset");
    assert!(matches!(reset, Error::Framing(_)), "{reset:?}");
    dying.join().expect("ended");
    for error in [refused, unsent, ended, reset] {
        assert_ne!(atomos_error::said(&error), "");
    }
    // Part of a frame is no frame yet.
    let mut pending = vec![3, 0, 0];
    assert_eq!(frame::read(&mut pending).expect("no frame yet"), None);
    pending.extend([0, b'a']);
    assert_eq!(frame::read(&mut pending).expect("no frame yet"), None);
    pending.extend(*b"bc");
    assert_eq!(
        frame::read(&mut pending).expect("a frame"),
        Some(b"abc".to_vec())
    );
    assert_eq!(pending, Vec::<u8>::new());
}

// Requirement: what the feed's service causes is its side, what the
// person's service meets of its own is its own (CONTRIBUTING §6, the
// person's side of decision 0205's amendment of 2026-12-27). Technique:
// every error the client says, each with the side it is. Oracle: the
// service is the person's side's peer.
#[test]
fn an_answer_of_the_service_s_is_the_peer_s_and_a_step_of_the_client_s_own_is_its_own() {
    let errno = atomos_syscall_process::Errno::PERM;
    for refusal in refusals() {
        assert_eq!(
            Error::Refused(refusal.clone()).side(),
            refusal.side(),
            "{refusal:?}"
        );
    }
    for (error, side) in [
        (Error::Answer, Side::Peer),
        (Error::Frame { length: usize::MAX }, Side::Peer),
        (Error::Ended, Side::Peer),
        (
            Error::Framing(std::io::Error::from(std::io::ErrorKind::BrokenPipe)),
            Side::Peer,
        ),
        (
            Error::Varlink(connection::Error::TimedOut(std::time::Duration::from_secs(
                1,
            ))),
            Side::Peer,
        ),
        (
            Error::Framing(std::io::Error::from(std::io::ErrorKind::OutOfMemory)),
            Side::Own,
        ),
        (Error::Varlink(connection::Error::Socket(errno)), Side::Own),
        (Error::Exchange(errno), Side::Own),
        (
            Error::Unreachable {
                path: "/run/none".into(),
                source: connection::Error::Ended,
            },
            Side::Own,
        ),
    ] {
        assert_eq!(error.side(), side, "{}", atomos_error::said(&error));
    }
}
