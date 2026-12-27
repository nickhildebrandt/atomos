// SPDX-License-Identifier: Apache-2.0

//! The exchange over the feed's socket, both ways: the service's answers
//! to the Varlink service interface, to `Grant` refused with each typed
//! error a user without a mount of their own meets, to what is no call it
//! answers; and the session's side reading each answer -- a refusal by its
//! name, a reply that is no grant as none, the frames that follow a grant
//! in the very bytes of its reply. A grant served whole is atomos-search's
//! tests/namespaced.rs.

mod common;

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;

use atomos_error::{Side, Sided as _};
use atomos_journal::{Priority, per_connection};
use atomos_json::{Map, Value, json};
use atomos_search_feed::client::requested;
use atomos_search_feed::grant::Refusal;
use atomos_search_feed::{DESCRIPTION, Error, GRANT, INTERFACE, LIMIT, PATIENCE};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::connection;
use atomos_varlink::message::Call;

use common::{answering, opened, service};

/// `call` of the service at `path` with `descriptors`, asked to upgrade
/// where `upgrade` says: the reply's error and parameters.
fn called(
    path: &Path,
    method: &str,
    parameters: Value,
    descriptors: Vec<std::os::fd::OwnedFd>,
    upgrade: bool,
) -> (Option<String>, Value) {
    let mut client = Client::connect(path, LIMIT).expect("connected");
    let parameters = match parameters {
        Value::Object(parameters) => parameters,
        _ => Map::new(),
    };
    let mut call = Call::new(method, parameters);
    call.upgrade = upgrade;
    let answer = client.call(&call, descriptors, PATIENCE).expect("answered");
    (answer.reply.error, Value::Object(answer.reply.parameters))
}

#[test]
fn the_interface_describes_its_method_and_every_refusal() {
    assert_eq!(INTERFACE, "de.ts13.atomos.SearchFeed");
    assert_eq!(GRANT, format!("{INTERFACE}.Grant"));
    assert!(DESCRIPTION.contains("interface de.ts13.atomos.SearchFeed\n"));
    assert!(DESCRIPTION.contains("method Grant() -> (datasets: []string)\n"));
    for refusal in [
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
    ] {
        let word = refusal.word();
        let member = word
            .strip_prefix("de.ts13.atomos.SearchFeed.")
            .expect(&word);
        assert!(
            DESCRIPTION.contains(&format!("error {member} (")),
            "{member}"
        );
    }
}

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

#[test]
fn the_service_says_what_it_is_and_refuses_what_it_does_not_answer() {
    let place = tempfile::tempdir().expect("a place");
    let (path, served) = service(place.path(), Ok(Vec::new()));
    let mut client = Client::connect(&path, LIMIT).expect("connected");
    let mut asked = |method: &str, parameters: Value| {
        let Value::Object(parameters) = parameters else {
            panic!("an object");
        };
        let answer = client
            .call(&Call::new(method, parameters), Vec::new(), PATIENCE)
            .expect("answered");
        (answer.reply.error, Value::Object(answer.reply.parameters))
    };
    let (error, info) = asked("org.varlink.service.GetInfo", json!({}));
    assert_eq!(error, None);
    assert_eq!(info["vendor"], "atomos");
    assert_eq!(info["product"], "atomos-search-feed");
    assert_eq!(info["version"], atomos_version::STATED);
    assert_eq!(
        info["interfaces"],
        json!(["org.varlink.service", "de.ts13.atomos.SearchFeed"])
    );
    let (error, described) = asked(
        "org.varlink.service.GetInterfaceDescription",
        json!({ "interface": INTERFACE }),
    );
    assert_eq!(error, None);
    assert_eq!(described["description"], DESCRIPTION);
    // A method the interface does not declare ends the connection.
    let (error, _) = asked("de.ts13.atomos.SearchFeed.Watch", json!({}));
    assert_eq!(error.as_deref(), Some("org.varlink.service.MethodNotFound"));
    let ended = served.join().expect("served").expect_err("not answered");
    assert!(
        matches!(&ended, Error::Called { method } if method == "de.ts13.atomos.SearchFeed.Watch"),
        "{ended:?}"
    );
    assert_eq!(ended.side(), Side::Peer);
    // So does an interface it does not serve.
    fs::remove_file(&path).expect("removed");
    let (path, served) = service(place.path(), Ok(Vec::new()));
    let (error, parameters) = called(
        &path,
        "org.example.Search.Find",
        json!({}),
        Vec::new(),
        false,
    );
    assert_eq!(
        error.as_deref(),
        Some("org.varlink.service.InterfaceNotFound")
    );
    assert_eq!(parameters, json!({ "interface": "org.example.Search" }));
    let ended = served.join().expect("served").expect_err("not answered");
    assert!(matches!(ended, Error::Called { .. }), "{ended:?}");
    assert_ne!(atomos_error::said(&ended), "");
}

#[test]
fn a_grant_without_one_home_or_without_the_upgrade_is_refused_by_name() {
    let place = tempfile::tempdir().expect("a place");
    for (descriptors, upgrade, refusal) in [
        (0, true, Refusal::NoHome { passed: 0 }),
        (2, true, Refusal::NoHome { passed: 2 }),
        (1, false, Refusal::ExpectedUpgrade),
    ] {
        let (path, served) = service(place.path(), Ok(Vec::new()));
        let passed = (0..descriptors).map(|_| opened(place.path())).collect();
        let (error, parameters) = called(&path, GRANT, json!({}), passed, upgrade);
        let reply = atomos_varlink::message::Reply::failed(
            error.as_deref().expect("refused"),
            match parameters {
                Value::Object(parameters) => parameters,
                _ => Map::new(),
            },
        );
        assert_eq!(Refusal::of(&reply), refusal);
        let ended = served.join().expect("served").expect_err("refused");
        assert!(
            matches!(&ended, Error::Refused(why) if *why == refusal),
            "{ended:?}"
        );
        assert_eq!(ended.side(), Side::Peer, "{ended:?}");
        fs::remove_file(&path).expect("removed");
    }
}

#[test]
fn a_home_refused_is_said_to_the_session_by_its_name() {
    let place = tempfile::tempdir().expect("a place");
    let home = tempfile::tempdir().expect("a home");
    let (path, served) = service(place.path(), atomos_mounts::table());
    let refused = requested(&path, &opened(home.path())).expect_err("no mount's root");
    assert!(
        matches!(refused, Error::Refused(Refusal::NoMountRoot)),
        "{refused:?}"
    );
    let ended = served.join().expect("served").expect_err("refused");
    assert!(
        matches!(ended, Error::Refused(Refusal::NoMountRoot)),
        "{ended:?}"
    );
    // The peer's: the instance ends with success, its unit not failed.
    assert_eq!(ended.side(), Side::Peer);
    assert_eq!(per_connection::ended(&ended), (Priority::Notice, 0));
    // A table that cannot be read is said so, and why to the journal.
    fs::remove_file(&path).expect("removed");
    let unread = atomos_mounts::read(b"no table\n").expect_err("no table");
    let (path, served) = service(place.path(), Err(unread));
    let refused = requested(&path, &opened(home.path())).expect_err("no table");
    assert!(
        matches!(refused, Error::Refused(Refusal::MountsUnreadable)),
        "{refused:?}"
    );
    let ended = served.join().expect("served").expect_err("refused");
    assert!(matches!(ended, Error::Mounts(_)), "{ended:?}");
    // The service's own: the instance fails.
    assert_eq!(ended.side(), Side::Own);
    assert_eq!(
        per_connection::ended(&ended),
        (Priority::Error, per_connection::FAILED)
    );
}

#[test]
fn a_peer_that_sends_no_call_or_none_at_all_is_not_served() {
    let place = tempfile::tempdir().expect("a place");
    let (path, served) = service(place.path(), Ok(Vec::new()));
    let mut peer = UnixStream::connect(&path).expect("connected");
    peer.write_all(b"{\"parameters\":{}}\0")
        .expect("a reply sent");
    let ended = served.join().expect("served").expect_err("no call");
    assert!(
        matches!(
            ended,
            Error::Varlink(connection::Error::Unexpected("reply"))
        ),
        "{ended:?}"
    );
    assert_eq!(ended.side(), Side::Peer);
    fs::remove_file(&path).expect("removed");
    let (path, served) = service(place.path(), Ok(Vec::new()));
    drop(UnixStream::connect(&path).expect("connected"));
    let ended = served.join().expect("served").expect_err("nothing");
    assert!(
        matches!(ended, Error::Varlink(connection::Error::Ended)),
        "{ended:?}"
    );
    assert_eq!(ended.side(), Side::Peer);
}

#[test]
fn a_service_that_is_not_there_is_said() {
    let place = tempfile::tempdir().expect("a place");
    let unreachable =
        requested(&place.path().join("none"), &opened(place.path())).expect_err("no service");
    assert!(
        matches!(unreachable, Error::Unreachable { .. }),
        "{unreachable:?}"
    );
    assert!(atomos_error::said(&unreachable).contains("cannot be reached"));
}

#[test]
fn only_a_reply_that_names_the_datasets_is_a_grant() {
    let place = tempfile::tempdir().expect("a place");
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

#[test]
fn the_frames_that_follow_a_grant_are_read_from_the_bytes_of_its_reply_on() {
    // A service that sends the first half of a frame in the reply's own
    // write: the session keeps what Varlink read past the reply.
    let place = tempfile::tempdir().expect("a place");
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

/// The variable that makes this test binary a run that connects to the
/// feed's socket and hands its connection over (`atomos_testkit::peers`).
const HANDING: &str = "ATOMOS_SEARCH_FEED_TEST_HANDING";

/// The run's part: connect as its variable says, hand the connection over,
/// and end.
#[test]
fn a_run_hands_its_connection_over_where_its_variable_says() {
    atomos_testkit::peers::hand_over_where_asked(HANDING);
}

// Requirement: a grant is judged for the user the connection was made as
// (`SO_PEERCRED`, named by atomos-peer, decision 0216), never refused for
// a process that has ended since. Technique: a connection whose process
// ended before the service took it; oracle: the service answers it -- here
// the refusal a grant without a home earns -- rather than ending it
// unanswered for want of a caller.
#[test]
fn a_connection_whose_process_ended_before_it_was_taken_is_judged_as_its_user_s() {
    // Shallow (§5d rule 31): the run connects to the socket by its path.
    let place = atomos_testkit::shallow::directory("search-feed").expect("a place");
    let path = place.path().join("feed");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("listening");
    let (stream, _) = atomos_testkit::peers::handed_over(
        (
            "a_run_hands_its_connection_over_where_its_variable_says",
            HANDING,
        ),
        &path,
        None,
        place.path(),
    );
    let served = std::thread::spawn(move || {
        let (connection, _) = listener.accept().expect("a connection");
        atomos_search_feed::service::serve(
            connection,
            || Ok(Vec::new()),
            atomos_search_feed::service::Scope::Directory,
        )
    });
    let mut client = Client::over(stream, LIMIT);
    let mut call = Call::new(GRANT, Map::new());
    call.upgrade = true;
    let answer = client.call(&call, Vec::new(), PATIENCE).expect("answered");
    assert_eq!(Refusal::of(&answer.reply), Refusal::NoHome { passed: 0 });
    let ended = served.join().expect("served").expect_err("refused");
    assert!(
        matches!(&ended, Error::Refused(Refusal::NoHome { passed: 0 })),
        "{ended:?}"
    );
}

/// Verifies: REQ-NAMESPACE-6. Technique: partition, the interface's name,
/// its errors and its socket. Oracle: specification, decision 0319's
/// names.
#[test]
fn every_interface_atomos_serves_is_named_within_its_namespace_at_its_socket() {
    assert_eq!(
        atomos_search_feed::DEFINITION.name(),
        "de.ts13.atomos.SearchFeed"
    );
    assert_eq!(atomos_search_feed::INTERFACE, "de.ts13.atomos.SearchFeed");
    assert_eq!(
        atomos_search_feed::SOCKET,
        "/run/atomos-search-feed/de.ts13.atomos.SearchFeed"
    );
    assert_eq!(atomos_search_feed::GRANT, "de.ts13.atomos.SearchFeed.Grant");
}

// Requirement: what any person may cause never fails the feed's unit; a
// fault of the service's own does (CONTRIBUTING §6). Technique: every
// refusal and every error of the exchange, each with the side it is.
// Oracle: decision 0205 point 6 -- a home that is not the person's own
// home dataset is refused, by design, to whoever asks.
#[test]
fn a_refusal_of_what_was_asked_is_the_peer_s_and_a_step_of_the_service_s_own_is_its_own() {
    let errno = atomos_syscall_process::Errno::PERM;
    for (refusal, side) in [
        (Refusal::NoHome { passed: 2 }, Side::Peer),
        (Refusal::ExpectedUpgrade, Side::Peer),
        (Refusal::NoDirectory, Side::Peer),
        (Refusal::Foreign { owner: 0, peer: 1 }, Side::Peer),
        (Refusal::NoMountRoot, Side::Peer),
        (
            Refusal::Unmounted {
                device: "0:0".to_owned(),
            },
            Side::Peer,
        ),
        (Refusal::Part { root: "/@".into() }, Side::Peer),
        (
            Refusal::NotAHome {
                kind: "vfat".into(),
                origin: "/dev/sdb1".into(),
            },
            Side::Peer,
        ),
        (Refusal::Elsewhere { point: "/".into() }, Side::Peer),
        (Refusal::Unexamined(errno), Side::Peer),
        (
            Refusal::Other {
                error: "org.varlink.service.PermissionDenied".into(),
            },
            Side::Peer,
        ),
        (Refusal::MountsUnreadable, Side::Own),
        (Refusal::Kernel(errno), Side::Own),
    ] {
        assert_eq!(refusal.side(), side, "{refusal:?}");
        assert_eq!(Error::Refused(refusal.clone()).side(), side, "{refusal:?}");
    }
    let broken = || std::io::Error::from(std::io::ErrorKind::BrokenPipe);
    for (error, side) in [
        (
            Error::Called {
                method: "a.b.C".into(),
            },
            Side::Peer,
        ),
        (Error::Answer, Side::Peer),
        (Error::Frame { length: usize::MAX }, Side::Peer),
        (Error::Ended, Side::Peer),
        (Error::Framing(broken()), Side::Peer),
        (
            Error::Varlink(connection::Error::TimedOut(PATIENCE)),
            Side::Peer,
        ),
        (
            Error::Framing(std::io::Error::from(std::io::ErrorKind::OutOfMemory)),
            Side::Own,
        ),
        (Error::Varlink(connection::Error::Socket(errno)), Side::Own),
        (Error::Shed(errno), Side::Own),
        (Error::Exchange(errno), Side::Own),
        (
            Error::Malformed(
                atomos_syscall::fs::fanotify::without_pids(&mut [1, 2, 3]).expect_err("no event"),
            ),
            Side::Own,
        ),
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
