// SPDX-License-Identifier: Apache-2.0

//! The test's multiplexer held to systemd's word on what the real one
//! answers (`docs/USER_GROUP_API.md`), asked over Varlink as a client of
//! another implementation would ask it: a call without the service's name
//! is `BadService`, an ID and a name of two records is
//! `ConflictingRecordFound`, a method it does not have is Varlink's
//! `MethodNotFound`, every group is enumerated to a call that asks for
//! more, and a call that is no call ends the connection. And the test's
//! helper itself: a client that waits before it asks is answered, one that
//! reads slowly is answered whole, one that holds its connection or does
//! not read, or a socket gone with its directory, does not keep it from
//! stopping, and a socket where one cannot be bound is refused.

use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use atomos_json::{Value, json};
use atomos_testkit::timeout::Timeout;
use atomos_user_database::multiplexer::{Multiplexer, Records, group, user};
use atomos_varlink::client::Client;
use atomos_varlink::connection::Error;
use atomos_varlink::message::{Call, Reply};

/// How long a test waits for each reply.
fn within() -> Duration {
    Timeout::Answer.duration()
}

/// A multiplexer of two users and two groups, and a client of it.
fn asked() -> (atomos_testkit::shallow::Directory, Multiplexer, Client) {
    let directory =
        atomos_testkit::shallow::directory("user-database-multiplexer").expect("a directory");
    let multiplexer = Multiplexer::serving(
        &directory.path().join("userdb/io.systemd.Multiplexer"),
        Records {
            // Each written by the helpers a test of another crate writes
            // its records with, which the replies below hold to systemd's
            // form.
            users: vec![user("root", 0), user("ada", 1000)],
            groups: vec![group("root", 0), group("sudo", 27)],
            ..Records::default()
        },
    )
    .expect("the multiplexer serving");
    let client = Client::connect(multiplexer.socket(), 1 << 16, Timeout::Answer.duration())
        .expect("connected");
    (directory, multiplexer, client)
}

/// The replies to `method` with `parameters`, asking for more where
/// `more`.
fn replies(client: &mut Client, method: &str, parameters: Value, more: bool) -> Vec<Reply> {
    let Value::Object(parameters) = parameters else {
        panic!("parameters are an object");
    };
    let mut call = Call::new(&format!("io.systemd.UserDatabase.{method}"), parameters);
    call.more = more;
    client.send(&call, Vec::new(), within()).expect("sent");
    let mut replies = Vec::new();
    loop {
        let reply = client.receive(within()).expect("a reply").reply;
        let continues = reply.continues;
        replies.push(reply);
        if !continues {
            return replies;
        }
    }
}

/// The error of the one reply in `replies`.
fn error(replies: &[Reply]) -> Option<&str> {
    match replies {
        [reply] => reply.error.as_deref(),
        _ => panic!("{} replies", replies.len()),
    }
}

#[test]
fn a_call_that_does_not_name_the_service_is_a_bad_service() {
    let (_directory, _multiplexer, mut client) = asked();
    for parameters in [
        json!({"uid": 0}),
        json!({"uid": 0, "service": "io.systemd.Other"}),
    ] {
        assert_eq!(
            error(&replies(&mut client, "GetUserRecord", parameters, false)),
            Some("io.systemd.UserDatabase.BadService")
        );
    }
}

#[test]
fn an_id_and_a_name_of_two_records_conflict() {
    let (_directory, _multiplexer, mut client) = asked();
    let service = "io.systemd.Multiplexer";
    let both = |uid: u32, name: &str| json!({"uid": uid, "userName": name, "service": service});
    assert_eq!(
        error(&replies(
            &mut client,
            "GetUserRecord",
            both(0, "ada"),
            false
        )),
        Some("io.systemd.UserDatabase.ConflictingRecordFound")
    );
    assert_eq!(
        error(&replies(
            &mut client,
            "GetUserRecord",
            both(1000, "ada"),
            false
        )),
        None
    );
    assert_eq!(
        error(&replies(
            &mut client,
            "GetUserRecord",
            both(7, "nobody"),
            false
        )),
        Some("io.systemd.UserDatabase.NoRecordFound")
    );
}

#[test]
fn a_method_it_does_not_have_is_not_found() {
    let (_directory, _multiplexer, mut client) = asked();
    let answered = replies(
        &mut client,
        "GetMemberships",
        json!({"service": "io.systemd.Multiplexer"}),
        true,
    );
    assert_eq!(error(&answered), Some("org.varlink.service.MethodNotFound"));
    assert_eq!(
        answered[0].parameters.get("method"),
        Some(&json!("io.systemd.UserDatabase.GetMemberships"))
    );
}

#[test]
fn every_group_is_enumerated_to_a_call_that_asks_for_more() {
    let (_directory, multiplexer, mut client) = asked();
    let answered = replies(
        &mut client,
        "GetGroupRecord",
        json!({"service": "io.systemd.Multiplexer"}),
        true,
    );
    let names: Vec<&Value> = answered
        .iter()
        .filter_map(|reply| reply.parameters.get("record")?.get("groupName"))
        .collect();
    assert_eq!(names, [&json!("root"), &json!("sudo")]);
    assert!(
        answered
            .iter()
            .all(|reply| reply.parameters.get("incomplete") == Some(&json!(false)))
    );
    assert_eq!(multiplexer.calls(), 1);
}

#[test]
fn a_message_that_is_no_call_ends_the_connection() {
    let (_directory, multiplexer, client) = asked();
    drop(client);
    let mut stream = UnixStream::connect(multiplexer.socket()).expect("connected");
    stream.write_all(b"{\"parameters\":{}}\0").expect("written");
    let mut client = Client::over(stream, 1 << 16);
    assert!(matches!(client.receive(within()), Err(Error::Ended)));
    assert_eq!(multiplexer.calls(), 0);
}

#[test]
fn a_client_that_waits_is_answered_and_none_keeps_the_multiplexer_from_stopping() {
    let (directory, multiplexer, mut client) = asked();
    // A client that asks only once the multiplexer waited for it.
    assert!(multiplexer.waited_for_a_client(within()));
    let answered = replies(
        &mut client,
        "GetUserRecord",
        json!({"uid": 1000, "service": "io.systemd.Multiplexer"}),
        false,
    );
    assert_eq!(error(&answered), None);
    // The client holds its connection, the directory goes first, and the
    // multiplexer still stops.
    drop(directory);
    assert!(
        stops(multiplexer),
        "the multiplexer stopped while its client held on"
    );
    drop(client);
}

/// A multiplexer of more users than a socket holds the answer of at once,
/// a client that asked for every one of them, and the users' number.
fn asked_for_many() -> (
    atomos_testkit::shallow::Directory,
    Multiplexer,
    Client,
    usize,
) {
    let many = 10_000;
    let directory =
        atomos_testkit::shallow::directory("user-database-multiplexer").expect("a directory");
    let multiplexer = Multiplexer::serving(
        &directory.path().join("io.systemd.Multiplexer"),
        Records {
            users: (0..many)
                .map(|uid| json!({"userName": format!("user{uid}"), "uid": uid}))
                .collect(),
            ..Records::default()
        },
    )
    .expect("the multiplexer serving");
    let mut client = Client::connect(multiplexer.socket(), 1 << 16, Timeout::Answer.duration())
        .expect("connected");
    let Value::Object(parameters) = json!({"service": "io.systemd.Multiplexer"}) else {
        panic!("parameters are an object");
    };
    let mut call = Call::new("io.systemd.UserDatabase.GetUserRecord", parameters);
    call.more = true;
    client.send(&call, Vec::new(), within()).expect("sent");
    (
        directory,
        multiplexer,
        client,
        usize::try_from(many).expect("a count"),
    )
}

/// Drops `multiplexer` and says whether it stopped within the test's
/// deadline.
fn stops(multiplexer: Multiplexer) -> bool {
    let (stopped, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(multiplexer);
        stopped.send(()).expect("the test still waits");
    });
    told.recv_timeout(within()).is_ok()
}

#[test]
fn a_client_that_reads_slowly_is_answered_whole() {
    let (_directory, multiplexer, mut client, many) = asked_for_many();
    // The answer fills the socket while the client does not read.
    assert!(multiplexer.waited_for_a_client(within()));
    let mut answered = 0;
    loop {
        let reply = client.receive(within()).expect("a reply").reply;
        assert_eq!(reply.error, None);
        answered += 1;
        if !reply.continues {
            break;
        }
    }
    assert_eq!(answered, many);
}

#[test]
fn a_client_that_does_not_read_its_answer_does_not_keep_the_multiplexer_from_stopping() {
    let (_directory, multiplexer, client, _) = asked_for_many();
    assert!(multiplexer.waited_for_a_client(within()));
    assert!(stops(multiplexer), "it stopped while its answer was unread");
    drop(client);
}

#[test]
fn a_socket_where_one_cannot_be_bound_is_refused() {
    // The root: a directory, and in none.
    let refused = Multiplexer::serving(Path::new("/"), Records::default())
        .expect_err("no socket at the root");
    assert_eq!(refused.kind(), std::io::ErrorKind::AddrInUse);
}
