// SPDX-License-Identifier: Apache-2.0

//! The binding held to the bytes of PostgreSQL's protocol, as a server the
//! test plays sends them (`atomos_testkit::postgres_stand_in`): libpq's
//! every path the binding takes reached without a server -- a connection
//! made, values in binary and of a mebibyte, a statement prepared and run
//! by its name, an error's and a notice's fields, a receiver that panics, a
//! connection on another thread and a result that outlives it, a server
//! that closes the connection halfway through a result, one that stops
//! answering there, one that reads none of a command, one that stops
//! reading one and closes, a start libpq fails on the way, and a row whose
//! value runs past its message. The same behaviours are held to PostgreSQL
//! itself by tests/postgresql.rs, which the mechanism stage runs.

use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_libpq::{Answer, Connection, Diagnostic, Error, State, Status, Transaction};
use atomos_pgwire::backend::Status as Ready;
use atomos_pgwire::frame;
use atomos_testkit::postgres_stand_in::{
    Asked, Reply, StandIn, complete, data_row, fields, row_description,
};
use atomos_testkit::timeout::Timeout;

/// `int4`'s OID (`pg_type`).
const INT4: u32 = 23;
/// `int8`'s OID.
const INT8: u32 = 20;
/// `text`'s OID.
const TEXT: u32 = 25;

/// A connection to `server`, its notices handed to `receiver`.
fn connected_to(
    server: &StandIn,
    receiver: impl Fn(&Diagnostic) + Send + Sync + 'static,
) -> Connection {
    bounded_to(server, Timeout::Answer.duration(), receiver)
}

/// A connection to `server` whose every command is bounded by `within`,
/// its notices handed to `receiver`.
fn bounded_to(
    server: &StandIn,
    within: Duration,
    receiver: impl Fn(&Diagnostic) + Send + Sync + 'static,
) -> Connection {
    let host = server.directory().to_str().expect("a UTF-8 directory");
    Connection::connect(
        &[("host", host), ("user", "atomos"), ("dbname", "items")],
        Instant::now() + Timeout::Answer.duration(),
        within,
        receiver,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What `command` answered.
fn executed(connection: &mut Connection, command: &str) -> Answer {
    connection
        .execute(command)
        .unwrap_or_else(|error| panic!("{command}: {}", atomos_error::said(&error)))
}

/// An answer of one text column, `value`, and its tag.
fn one(value: &[u8]) -> Reply {
    let mut messages = row_description(&[("value", TEXT, 0)]);
    messages.extend(data_row(&[Some(value)]));
    messages.extend(complete("SELECT 1"));
    Reply::Answer(messages, Ready::Idle)
}

/// The notices a receiver was handed.
type Heard = Arc<Mutex<Vec<Diagnostic>>>;

/// A receiver that keeps every notice in `heard`.
fn keeping(heard: &Heard) -> impl Fn(&Diagnostic) + Send + Sync + 'static {
    let kept = Arc::clone(heard);
    move |notice| {
        kept.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(notice.clone());
    }
}

/// Verifies: PQ-2, PQ-9
///
/// Verifies: REQ-DATABASE-210. Technique: a worked example -- a connection
/// made on the socket of the server the test plays, a query and its
/// answer. Oracle: PostgreSQL's protocol (chapter 53): the login's
/// `ReadyForQuery` makes the connection idle in no transaction, and a
/// simple query's text arrives as it was given.
#[test]
fn a_connection_is_made_on_the_server_s_socket_and_its_query_answered() {
    let server = StandIn::start(1, Box::new(|_| one(b"1")));
    let mut connection = connected_to(&server, |_| {});
    assert_eq!(
        (connection.state(), connection.transaction()),
        (State::Connected, Transaction::Idle)
    );
    let answer = executed(&mut connection, "SELECT 1");
    assert_eq!(answer.status(), Status::TuplesOk);
    assert_eq!(
        (
            answer.column_name(0),
            answer.column_type(0),
            answer.column_binary(0)
        ),
        (Some("value"), Some(TEXT), Some(false))
    );
    assert_eq!(answer.value(0, 0), Some(Some(&b"1"[..])));
    assert_eq!(answer.affected(), Some(1));
    drop(connection);
    assert_eq!(server.finish(), [Asked::Query("SELECT 1".to_owned())]);
}

/// Verifies: PQ-5, PQ-6, PQ-7
///
/// Verifies: REQ-DATABASE-201, REQ-DATABASE-202. Technique: equivalence
/// partitioning -- a number, a text, a NULL, and a value of a mebibyte.
/// Oracle: PostgreSQL's protocol, `Bind` and `DataRow` (section 53.7):
/// every parameter is bound in binary with its bytes, a NULL as no value,
/// and every value of a row is read whole by its length.
#[test]
fn parameters_cross_in_binary_and_values_are_read_whole() {
    let mebibyte = vec![b'x'; 1 << 20];
    let long = mebibyte.clone();
    let server = StandIn::start(
        1,
        Box::new(move |asked| {
            let mut messages = row_description(&[("next", INT8, 1), ("long", TEXT, 1)]);
            let next = 8_i64.to_be_bytes();
            messages.extend(data_row(&[Some(&next), Some(&long)]));
            messages.extend(data_row(&[None, Some(b"")]));
            messages.extend(complete("SELECT 2"));
            assert!(matches!(asked, Asked::Extended { .. }), "{asked:?}");
            Reply::Answer(messages, Ready::Idle)
        }),
    );
    let mut connection = connected_to(&server, |_| {});
    let answer = connection
        .execute_with(
            "SELECT $1::int8 + 1, repeat('x', 1048576), $2::text, $3::int4",
            &[INT8, TEXT, INT4],
            &[Some(&7_i64.to_be_bytes()), Some(b"word"), None],
        )
        .expect("answered");
    assert_eq!(
        (answer.status(), answer.rows(), answer.columns()),
        (Status::TuplesOk, 2, 2)
    );
    assert_eq!(answer.column_binary(1), Some(true));
    assert_eq!(answer.value(0, 0), Some(Some(&8_i64.to_be_bytes()[..])));
    assert_eq!(answer.value(0, 1).flatten().map(<[u8]>::len), Some(1 << 20));
    assert_eq!(answer.value(0, 1), Some(Some(&mebibyte[..])));
    assert_eq!(
        (answer.value(1, 0), answer.value(1, 1)),
        (Some(None), Some(Some(&b""[..])))
    );
    assert_eq!((answer.value(2, 0), answer.value(0, 2)), (None, None));
    assert_eq!(answer.affected(), Some(2));
    drop(connection);
    let [
        Asked::Extended {
            parsed,
            statement,
            values,
            executed,
        },
    ] = &server.finish()[..]
    else {
        panic!("one extended cycle");
    };
    assert_eq!(
        (parsed.as_deref(), statement.as_str(), *executed),
        (
            Some("SELECT $1::int8 + 1, repeat('x', 1048576), $2::text, $3::int4"),
            "",
            true
        )
    );
    assert_eq!(
        values,
        &[
            (1, Some(7_i64.to_be_bytes().to_vec())),
            (1, Some(b"word".to_vec())),
            (1, None)
        ]
    );
}

/// Verifies: PQ-7
///
/// Verifies: REQ-DATABASE-201, REQ-DATABASE-205. Technique: state
/// transition -- a statement prepared, run by its name, then run where the
/// server refuses it, in a transaction that fails and ends. Oracle:
/// PostgreSQL's protocol -- a `Parse` acknowledged alone, a `Bind` of the
/// name parsed before, an `ErrorResponse`'s fields (section 53.8) and
/// `ReadyForQuery`'s transaction status, as libpq reads them (section
/// 32.2).
#[test]
fn a_statement_prepared_is_run_by_its_name_and_an_error_carries_its_fields() {
    let server = StandIn::start(
        1,
        Box::new(|asked| match asked.text() {
            Some("BEGIN") => Reply::Answer(complete("BEGIN"), Ready::Transaction),
            Some("SELECT $1::int4 * 2") => {
                let mut messages = row_description(&[("twice", INT4, 1)]);
                messages.extend(data_row(&[Some(&42_i32.to_be_bytes())]));
                messages.extend(complete("SELECT 1"));
                Reply::Answer(messages, Ready::Transaction)
            }
            _ => Reply::Answer(
                fields(
                    b'E',
                    &[
                        (b'S', "ERROR"),
                        (b'V', "ERROR"),
                        (b'C', "23505"),
                        (b'M', "duplicate key value violates unique constraint"),
                        (b'D', "Key (id)=(1) already exists."),
                        (b'H', "Mind the key."),
                        (b'P', "8"),
                        (b's', "public"),
                        (b't', "items"),
                        (b'c', "id"),
                        (b'n', "items_pkey"),
                    ],
                ),
                Ready::Failed,
            ),
        }),
    );
    let mut connection = connected_to(&server, |_| {});
    executed(&mut connection, "BEGIN");
    assert_eq!(connection.transaction(), Transaction::Open);
    let prepared = connection
        .prepare("twice", "SELECT $1::int4 * 2", &[INT4])
        .expect("answered");
    assert_eq!(prepared.status(), Status::CommandOk);
    let run = connection
        .execute_prepared("twice", &[Some(&21_i32.to_be_bytes())])
        .expect("answered");
    assert_eq!(run.value(0, 0), Some(Some(&42_i32.to_be_bytes()[..])));
    let refused = executed(&mut connection, "INSERT INTO items VALUES (1)");
    let said = refused.diagnostic();
    assert_eq!(refused.status(), Status::FatalError);
    assert_eq!(
        (said.severity(), said.code(), said.position(), said.hint()),
        (Some("ERROR"), Some("23505"), Some(8), Some("Mind the key."))
    );
    assert_eq!(
        (
            said.schema(),
            said.table(),
            said.column(),
            said.constraint()
        ),
        (
            Some("public"),
            Some("items"),
            Some("id"),
            Some("items_pkey")
        )
    );
    assert_eq!(said.detail(), Some("Key (id)=(1) already exists."));
    assert_eq!(connection.transaction(), Transaction::Failed);
    drop(connection);
    let asked = server.finish();
    assert_eq!(asked.len(), 4);
    assert!(
        matches!(&asked[1], Asked::Extended { statement, executed: false, .. } if statement == "twice"),
        "{asked:?}"
    );
    assert!(
        matches!(&asked[2], Asked::Extended { parsed: Some(_), statement, executed: true, .. } if statement == "twice"),
        "{asked:?}"
    );
}

/// Verifies: PQ-8
///
/// Verifies: REQ-DATABASE-203. Technique: a worked example -- a warning and
/// a notice the server sends among a command's messages. Oracle:
/// PostgreSQL's protocol, `NoticeResponse` (section 53.7), and libpq's
/// notice processing (section 32.13): each reaches the receiver once, with
/// its fields, and the command's own result says nothing of them.
#[test]
fn every_notice_of_the_server_is_handed_to_the_receiver() {
    let server = StandIn::start(
        1,
        Box::new(|_| {
            let mut messages = fields(
                b'N',
                &[
                    (b'S', "WARNING"),
                    (b'V', "WARNING"),
                    (b'C', "01000"),
                    (b'M', "careful"),
                    (b'D', "mind it"),
                    (b'H', "look"),
                ],
            );
            messages.extend(fields(
                b'N',
                &[
                    (b'S', "NOTICE"),
                    (b'V', "NOTICE"),
                    (b'C', "00000"),
                    (b'M', "noted"),
                ],
            ));
            messages.extend(complete("DO"));
            Reply::Answer(messages, Ready::Idle)
        }),
    );
    let heard = Heard::default();
    let mut connection = connected_to(&server, keeping(&heard));
    let answer = executed(
        &mut connection,
        "DO $$ BEGIN RAISE WARNING 'careful'; END $$",
    );
    assert_eq!(
        (answer.status(), answer.affected()),
        (Status::CommandOk, None)
    );
    assert_eq!(answer.diagnostic().message(), None);
    let heard = heard.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert_eq!(heard.len(), 2, "{heard:?}");
    assert_eq!(
        (
            heard[0].severity(),
            heard[0].code(),
            heard[0].message(),
            heard[0].detail(),
            heard[0].hint()
        ),
        (
            Some("WARNING"),
            Some("01000"),
            Some("careful"),
            Some("mind it"),
            Some("look")
        )
    );
    assert_eq!(
        (heard[1].severity(), heard[1].message()),
        (Some("NOTICE"), Some("noted"))
    );
    drop(connection);
    server.finish();
}

/// The payload a receiver panics with.
#[derive(Debug, PartialEq, Eq)]
struct Raised(u32);

/// Verifies: PQ-8
///
/// Verifies: REQ-DATABASE-203. Technique: error guessing -- a receiver that
/// panics. Oracle: decision 0422 section 5.1 -- the panic does not unwind
/// into libpq; it is resumed with its payload once the call that heard the
/// notice has returned, and the connection serves on.
#[test]
fn a_receiver_s_panic_is_resumed_after_the_call_and_the_connection_serves_on() {
    let server = StandIn::start(
        1,
        Box::new(|asked| {
            if asked.text() == Some("SELECT 2") {
                return one(b"2");
            }
            let mut messages = fields(b'N', &[(b'S', "NOTICE"), (b'M', "loud")]);
            messages.extend(complete("DO"));
            Reply::Answer(messages, Ready::Idle)
        }),
    );
    let mut connection = connected_to(&server, |_| panic_any(Raised(7)));
    let resumed = catch_unwind(AssertUnwindSafe(|| {
        connection.execute("DO $$ BEGIN RAISE NOTICE 'loud'; END $$")
    }))
    .expect_err("the receiver's panic is resumed");
    assert_eq!(resumed.downcast_ref::<Raised>(), Some(&Raised(7)));
    let answer = executed(&mut connection, "SELECT 2");
    assert_eq!(answer.value(0, 0), Some(Some(&b"2"[..])));
    drop(connection);
    server.finish();
}

/// Verifies: PQ-2, PQ-3, PQ-8
///
/// Verifies: REQ-DATABASE-201. Technique: a worked example of each thread
/// verdict. Oracle: PostgreSQL 17's documentation, section 32.20 -- a
/// connection moved to another thread serves there; a result is read on
/// two threads at once, and after its connection is finished, as libpq's
/// notice hooks it carries stay live (section 32.13).
#[test]
fn a_connection_serves_on_another_thread_and_a_result_outlives_it() {
    let server = StandIn::start(
        1,
        Box::new(|asked| one(asked.text().unwrap_or("").as_bytes())),
    );
    let connection = connected_to(&server, |_| {});
    let (mut connection, answer) = std::thread::spawn(move || {
        let mut connection = connection;
        let answer = executed(&mut connection, "shared");
        (connection, answer)
    })
    .join()
    .expect("the thread ends");
    drop(executed(&mut connection, "again"));
    drop(connection);
    let answer = Arc::new(answer);
    let readers: Vec<_> = (0..2)
        .map(|_| {
            let answer = Arc::clone(&answer);
            std::thread::spawn(move || answer.value(0, 0).flatten().map(<[u8]>::to_vec))
        })
        .collect();
    for reader in readers {
        assert_eq!(reader.join().expect("read"), Some(b"shared".to_vec()));
    }
    server.finish();
}

/// Verifies: REQ-DATABASE-201. Technique: error guessing -- the server
/// closes the connection in the middle of a command's rows. Oracle:
/// libpq's states (section 32.2): the result is an error, the connection
/// fails and says why in libpq's words, its transaction state is unknown,
/// and a command after it is refused, in libpq's words, by the call that
/// sent none.
#[test]
fn a_connection_the_server_closes_in_the_middle_of_a_result_fails_and_says_why() {
    let server = StandIn::start(
        1,
        Box::new(|_| {
            let mut messages = row_description(&[("g", INT4, 0)]);
            messages.extend(data_row(&[Some(b"1")]));
            messages.extend(data_row(&[Some(b"2")]));
            Reply::Close(messages)
        }),
    );
    let mut connection = connected_to(&server, |_| {});
    let ended = executed(
        &mut connection,
        "SELECT g FROM generate_series(1, 100000) AS g",
    );
    assert_eq!(ended.status(), Status::FatalError);
    assert_eq!(
        (connection.state(), connection.transaction()),
        (State::Failed, Transaction::Unknown)
    );
    assert_ne!(connection.message(), "");
    let Err(Error::Foreign(refused)) = connection.execute("SELECT 1") else {
        panic!("a command on a lost connection is refused");
    };
    assert_eq!(refused.call(), "PQsendQuery");
    assert!(!refused.text().is_empty(), "{refused}");
    drop(connection);
    server.finish();
}

/// Verifies: REQ-DATABASE-211. Technique: fault injection -- the server
/// stops answering in the middle of a command's rows, and a command after
/// it. Oracle: the specification (the coordinator's ruling on decision 3
/// of the review of libpqbinding, 2026-12-31) -- a command past its bound
/// is refused as overdue, naming the call and the bound, and breaks the
/// connection: it is closed, says so, and refuses the next command without
/// sending it. Breaker: the bound taken out of the wait, the command waits
/// until the server gives up and is answered libpq's error, not refused.
#[test]
fn a_command_the_server_stops_answering_is_overdue_and_closes_the_connection() {
    let server = StandIn::start(
        1,
        Box::new(|_| {
            let mut messages = row_description(&[("g", INT4, 0)]);
            messages.extend(data_row(&[Some(b"1")]));
            Reply::Stall(messages)
        }),
    );
    let within = Timeout::Answer.duration() / 30;
    let mut connection = bounded_to(&server, within, |_| {});
    assert_eq!(connection.within(), within);
    let started = Instant::now();
    let overdue = connection.execute("SELECT g FROM generate_series(1, 100000) AS g");
    assert!(
        matches!(overdue, Err(Error::Overdue { call: "PQsendQuery", within: bound }) if bound == within),
        "{overdue:?}"
    );
    assert!(started.elapsed() >= within, "{:?}", started.elapsed());
    let said = atomos_error::said(&overdue.expect_err("overdue"));
    assert!(said.contains("the connection is closed"), "{said}");
    assert_eq!(
        (connection.state(), connection.transaction()),
        (State::Failed, Transaction::Unknown)
    );
    assert!(
        connection.message().contains("PQsendQuery had no answer"),
        "{}",
        connection.message()
    );
    let refused = connection.execute("SELECT 1");
    assert!(
        matches!(&refused, Err(Error::Closed(why)) if why.contains("no answer")),
        "{refused:?}"
    );
    drop(connection);
    assert_eq!(server.finish().len(), 1);
}

/// Verifies: REQ-DATABASE-211. Technique: error guessing -- a command of
/// eight mebibytes, more than the socket takes at once, sent to a server
/// that reads none of it. Oracle: the coordinator's ruling on decision 3
/// of the review of libpqbinding, 2026-12-31 -- every command is bounded,
/// its sending too: one whose rest the socket never takes is refused as
/// overdue, naming the call and the bound, and breaks the connection.
#[test]
fn a_command_the_server_never_reads_is_overdue_and_closes_the_connection() {
    let server = StandIn::deaf();
    let within = Timeout::Answer.duration() / 30;
    let mut connection = bounded_to(&server, within, |_| {});
    let value = vec![b'x'; 8 << 20];
    let overdue = connection.execute_with("SELECT $1", &[TEXT], &[Some(&value)]);
    assert!(
        matches!(overdue, Err(Error::Overdue { call: "PQsendQueryParams", within: bound })
            if bound == within),
        "{overdue:?}"
    );
    assert_eq!(connection.state(), State::Failed);
    drop(connection);
    assert_eq!(server.finish(), Vec::new());
}

/// Verifies: REQ-DATABASE-211. Technique: error guessing -- a command of
/// eight mebibytes, more than the socket takes at once, sent to a server
/// that reads a mebibyte of it and closes. Oracle: libpq's documentation of
/// a connection that does not block (PostgreSQL 17's documentation,
/// section 32.10) -- a command is sent as far as the socket takes it and
/// the rest by `PQflush()`, what the server sends meanwhile read; a server
/// that closes meanwhile fails the command with an error in libpq's words,
/// as `PQexec()` answers it, and with it the connection.
#[test]
fn a_command_the_server_stops_reading_and_closes_on_fails_with_the_connection() {
    let server = StandIn::closing_after(1 << 20);
    let mut connection = connected_to(&server, |_| {});
    let value = vec![b'x'; 8 << 20];
    let failed = connection
        .execute_with("SELECT $1", &[TEXT], &[Some(&value)])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(failed.status(), Status::FatalError);
    assert_eq!(
        (connection.state(), connection.transaction()),
        (State::Failed, Transaction::Unknown)
    );
    assert_ne!(connection.message(), "");
    drop(connection);
    assert_eq!(server.finish(), Vec::new());
}

/// Verifies: REQ-DATABASE-210. Technique: error guessing -- a start that
/// asks the server for a password the server never asks for. Oracle:
/// libpq's documentation of `require_auth` (PostgreSQL 17's documentation,
/// section 32.1.2) -- a server that completes the login without the method
/// required fails the start, which is the connection's refusal in libpq's
/// words.
#[test]
fn a_start_libpq_fails_on_the_way_is_refused_in_its_words() {
    let server = StandIn::start(1, Box::new(|_| Reply::Close(Vec::new())));
    let host = server.directory().to_str().expect("a UTF-8 directory");
    let refused = Connection::connect(
        &[
            ("host", host),
            ("user", "atomos"),
            ("dbname", "items"),
            ("require_auth", "password"),
        ],
        Instant::now() + Timeout::Answer.duration(),
        Timeout::Answer.duration(),
        |_| {},
    );
    assert!(
        matches!(&refused, Err(Error::Refused(said))
            if said.contains("authentication method requirement \"password\" failed")),
        "{refused:?}"
    );
    assert_eq!(server.finish(), Vec::new());
}

/// Verifies: REQ-DATABASE-201. Technique: error guessing -- a hostile
/// server: a `DataRow` whose value's length runs past its message, and
/// past every byte sent after it. Oracle: libpq 17.12's reading of a
/// `DataRow` (`fe-protocol3.c`, `getAnotherTuple()`): a value longer than
/// what was received is refused as "insufficient data in \"D\" message",
/// the result an error with no rows and no byte read past the message,
/// the connection's message libpq's words; the command's own end, which
/// follows, leaves the connection serving.
#[test]
fn a_row_whose_value_runs_past_its_message_is_refused_and_nothing_read() {
    let server = StandIn::start(
        1,
        Box::new(|asked| {
            if asked.text() == Some("SELECT 2") {
                return one(b"2");
            }
            let mut messages = row_description(&[("value", TEXT, 0)]);
            let mut body = 1_u16.to_be_bytes().to_vec();
            body.extend(i32::MAX.to_be_bytes());
            body.extend(b"abc");
            messages.extend(frame::write(b'D', &body));
            messages.extend(complete("SELECT 1"));
            Reply::Answer(messages, Ready::Idle)
        }),
    );
    let mut connection = connected_to(&server, |_| {});
    let refused = executed(&mut connection, "SELECT value FROM hostile");
    assert_eq!((refused.status(), refused.rows()), (Status::FatalError, 0));
    assert_eq!(refused.value(0, 0), None);
    let said = connection.message();
    assert!(
        said.contains("insufficient data in \"D\" message"),
        "{said}"
    );
    let answer = executed(&mut connection, "SELECT 2");
    assert_eq!(answer.value(0, 0), Some(Some(&b"2"[..])));
    drop(connection);
    server.finish();
}
