// SPDX-License-Identifier: Apache-2.0

//! The exchange over the feed's socket, both ways: the service's answers
//! to the Varlink service interface, to `Grant` refused with each typed
//! error a user without a mount of their own meets, to what is no call it
//! answers; and the session's client, atomos-search-feed-interface's,
//! reading the service's own refusals by their names. The client against
//! every other answer is the interface crate's tests/client.rs; a grant
//! served whole is tests/namespaced.rs.

mod common;

use std::fs;
use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::path::Path;

use atomos_search_feed::Error;
use atomos_search_feed_interface::client::requested;
use atomos_search_feed_interface::refusal::Refusal;
use atomos_search_feed_interface::{DESCRIPTION, GRANT, INTERFACE, LIMIT, PATIENCE};
use atomos_varlink::client::Client;
use atomos_varlink::connection;
use atomos_varlink::message::Call;
use serde_json::{Map, Value, json};

use common::{opened, service};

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
        matches!(
            refused,
            atomos_search_feed_interface::Error::Refused(Refusal::NoMountRoot)
        ),
        "{refused:?}"
    );
    let ended = served.join().expect("served").expect_err("refused");
    assert!(
        matches!(ended, Error::Refused(Refusal::NoMountRoot)),
        "{ended:?}"
    );
    // A table that cannot be read is said so, and why to the journal.
    fs::remove_file(&path).expect("removed");
    let unread = atomos_mounts::read(b"no table\n").expect_err("no table");
    let (path, served) = service(place.path(), Err(unread));
    let refused = requested(&path, &opened(home.path())).expect_err("no table");
    assert!(
        matches!(
            refused,
            atomos_search_feed_interface::Error::Refused(Refusal::MountsUnreadable)
        ),
        "{refused:?}"
    );
    let ended = served.join().expect("served").expect_err("refused");
    assert!(matches!(ended, Error::Mounts(_)), "{ended:?}");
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
    fs::remove_file(&path).expect("removed");
    let (path, served) = service(place.path(), Ok(Vec::new()));
    drop(UnixStream::connect(&path).expect("connected"));
    let ended = served.join().expect("served").expect_err("nothing");
    assert!(
        matches!(ended, Error::Varlink(connection::Error::Ended)),
        "{ended:?}"
    );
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
