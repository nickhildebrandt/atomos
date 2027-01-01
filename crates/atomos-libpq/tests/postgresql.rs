// SPDX-License-Identifier: Apache-2.0

//! The binding held to libpq and PostgreSQL 17 themselves, as Debian
//! packages them, pinned and laid over the machine's (decision 0077): a
//! connection made on the server's socket, parameters and values crossing
//! in binary, statements prepared and run, errors and notices with their
//! fields, a transaction's state as libpq hears it, a connection the
//! server ends in the middle of a result, and results and connections
//! across threads. Each behaviour is held without a server as well, to
//! the stand-in's bytes (`tests/stand_in.rs`); here, to the server's.

use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use atomos_libpq::{Answer, Connection, Diagnostic, Error, State, Status, Transaction};
use atomos_testkit::postgres::{Postgres, SUPERUSER};
use atomos_testkit::timeout::Timeout;

/// `int4`, `int8`, `text` and `bool`'s OIDs (`pg_type`).
const INT4: u32 = 23;
/// `int8`'s OID.
const INT8: u32 = 20;
/// `text`'s OID.
const TEXT: u32 = 25;
/// `bool`'s OID.
const BOOL: u32 = 16;

/// A connection to `database` of `server` as its superuser, its notices
/// handed to `receiver`.
fn logged_in(
    server: &Postgres,
    database: &str,
    receiver: impl Fn(&Diagnostic) + Send + Sync + 'static,
) -> Result<Connection, Error> {
    let host = server
        .socket_directory()
        .to_str()
        .expect("a UTF-8 directory");
    Connection::connect(
        &[
            ("host", host),
            ("user", SUPERUSER),
            ("dbname", database),
            ("client_encoding", "UTF8"),
        ],
        Instant::now() + Timeout::Answer.duration(),
        Timeout::Answer.duration(),
        receiver,
    )
}

/// A connection to the server's `postgres` database, its notices dropped.
fn connected(server: &Postgres) -> Connection {
    logged_in(server, "postgres", |_| {})
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What `command` answered, which libpq made.
fn answered(connection: &mut Connection, command: &str) -> Answer {
    connection
        .execute(command)
        .unwrap_or_else(|error| panic!("{command}: {}", atomos_error::said(&error)))
}

/// Verifies: REQ-DATABASE-210. Technique: a worked example and an error
/// guess -- a database the server has, and one it does not. Oracle:
/// PostgreSQL itself -- the connection made on its socket answers a query
/// as the text the simple protocol carries, stands idle in no
/// transaction, and a login to a database it does not have is refused in
/// its words (SQLSTATE 3D000's message names the database).
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_connection_is_made_on_the_server_s_socket_and_refused_where_it_has_no_database() {
    let server = Postgres::start();
    let mut connection = connected(&server);
    assert_eq!(
        (connection.state(), connection.transaction()),
        (State::Connected, Transaction::Idle)
    );
    let answer = answered(&mut connection, "SELECT 1");
    assert_eq!(answer.status(), Status::TuplesOk);
    assert_eq!(
        (answer.column_type(0), answer.column_binary(0)),
        (Some(INT4), Some(false))
    );
    assert_eq!(answer.value(0, 0), Some(Some(&b"1"[..])));
    let Err(Error::Refused(refused)) = logged_in(&server, "absent", |_| {}) else {
        panic!("a database the server does not have is refused");
    };
    assert!(refused.contains("\"absent\""), "{refused}");
    server.stop();
}

/// Verifies: REQ-DATABASE-201, REQ-DATABASE-202. Technique: equivalence
/// partitioning -- a number, a text, a NULL, and a value of a mebibyte.
/// Oracle: PostgreSQL's binary forms (`int8send`, `textsend`, `boolsend`):
/// an `int8` is eight bytes, big-endian; a text its bytes; a `bool` one
/// byte; every value is read whole, by its length, and the command's tag
/// counts its row.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn parameters_and_values_cross_in_binary_and_are_read_whole() {
    let server = Postgres::start();
    let mut connection = connected(&server);
    let answer = connection
        .execute_with(
            "SELECT $1::int8 + 1 AS next, $2::text AS word, $3::int4 IS NULL AS absent",
            &[INT8, TEXT, INT4],
            &[Some(&7_i64.to_be_bytes()), Some(b"word"), None],
        )
        .expect("answered");
    assert_eq!(answer.status(), Status::TuplesOk);
    assert_eq!((answer.rows(), answer.columns()), (1, 3));
    assert_eq!(
        (0..3)
            .map(|column| answer.column_name(column))
            .collect::<Vec<_>>(),
        [Some("next"), Some("word"), Some("absent")]
    );
    assert_eq!(
        (0..3)
            .map(|column| answer.column_type(column))
            .collect::<Vec<_>>(),
        [Some(INT8), Some(TEXT), Some(BOOL)]
    );
    assert_eq!(answer.column_binary(1), Some(true));
    assert_eq!(answer.value(0, 0), Some(Some(&8_i64.to_be_bytes()[..])));
    assert_eq!(answer.value(0, 1), Some(Some(&b"word"[..])));
    assert_eq!(answer.value(0, 2), Some(Some(&[1][..])));
    assert_eq!(answer.affected(), Some(1));
    let mebibyte = 1_i32 << 20;
    let long = connection
        .execute_with(
            "SELECT repeat('x', $1::int4)",
            &[INT4],
            &[Some(&mebibyte.to_be_bytes())],
        )
        .expect("answered");
    let value = long.value(0, 0).flatten().expect("a value");
    assert_eq!(value.len(), 1 << 20);
    assert!(value.iter().all(|byte| *byte == b'x'));
    assert_eq!(long.value(0, 1), None);
    server.stop();
}

/// Verifies: REQ-DATABASE-201. Technique: state transition -- a statement
/// prepared, run, prepared again under its name, and one never prepared
/// run. Oracle: PostgreSQL's SQLSTATEs (appendix A): 42P05 for a prepared
/// statement that exists, 26000 for one that does not.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_statement_is_prepared_once_and_run_by_its_name() {
    let server = Postgres::start();
    let mut connection = connected(&server);
    let prepared = connection
        .prepare("twice", "SELECT $1::int4 * 2", &[INT4])
        .expect("answered");
    assert_eq!(prepared.status(), Status::CommandOk);
    let run = connection
        .execute_prepared("twice", &[Some(&21_i32.to_be_bytes())])
        .expect("answered");
    assert_eq!(run.value(0, 0), Some(Some(&42_i32.to_be_bytes()[..])));
    let again = connection
        .prepare("twice", "SELECT 1", &[])
        .expect("answered");
    assert_eq!(
        (again.status(), again.diagnostic().code()),
        (Status::FatalError, Some("42P05"))
    );
    let never = connection.execute_prepared("never", &[]).expect("answered");
    assert_eq!(never.diagnostic().code(), Some("26000"));
    server.stop();
}

/// Verifies: REQ-DATABASE-201, REQ-DATABASE-205. Technique: state
/// transition -- a transaction begun, failed and rolled back -- and
/// equivalence partitioning of errors: a syntax error and a unique
/// violation. Oracle: PostgreSQL's fields of an error (section 53.8) and
/// libpq's transaction states (section 32.2): the error's SQLSTATE,
/// severity, position and objects as the server names them.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn an_error_carries_its_fields_and_a_transaction_its_state() {
    let server = Postgres::start();
    let mut connection = connected(&server);
    answered(&mut connection, "BEGIN");
    assert_eq!(connection.transaction(), Transaction::Open);
    let syntax = answered(&mut connection, "SELEC 1");
    let said = syntax.diagnostic();
    assert_eq!(syntax.status(), Status::FatalError);
    assert_eq!(
        (said.severity(), said.code(), said.position()),
        (Some("ERROR"), Some("42601"), Some(1))
    );
    assert!(
        said.message()
            .is_some_and(|message| message.contains("SELEC")),
        "{said:?}"
    );
    assert_eq!(connection.transaction(), Transaction::Failed);
    answered(&mut connection, "ROLLBACK");
    assert_eq!(connection.transaction(), Transaction::Idle);
    answered(&mut connection, "CREATE TABLE items (id int4 PRIMARY KEY)");
    let inserted = answered(&mut connection, "INSERT INTO items VALUES (1), (2)");
    assert_eq!(inserted.affected(), Some(2));
    let twice = answered(&mut connection, "INSERT INTO items VALUES (1)");
    let said = twice.diagnostic();
    assert_eq!(
        (said.code(), said.schema(), said.table(), said.constraint()),
        (
            Some("23505"),
            Some("public"),
            Some("items"),
            Some("items_pkey")
        )
    );
    assert!(
        said.detail()
            .is_some_and(|detail| detail.contains("(id)=(1)")),
        "{said:?}"
    );
    assert_eq!(said.unreadable(), 0);
    let null = answered(
        &mut connection,
        "ALTER TABLE items ADD COLUMN note text NOT NULL",
    );
    assert_eq!(
        (null.diagnostic().code(), null.diagnostic().column()),
        (Some("23502"), Some("note"))
    );
    server.stop();
}

/// The notices a receiver was handed.
type Heard = Arc<Mutex<Vec<Diagnostic>>>;

/// Verifies: REQ-DATABASE-203. Technique: a worked example -- a warning and
/// a notice raised by the server. Oracle: PostgreSQL's `RAISE` (PL/pgSQL,
/// section 41.9): each reaches the receiver once, with its severity,
/// SQLSTATE, message, detail and hint, and the command's own result says
/// nothing of them.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn every_notice_of_the_server_is_handed_to_the_receiver() {
    let server = Postgres::start();
    let heard: Heard = Arc::default();
    let kept = Arc::clone(&heard);
    let mut connection = logged_in(&server, "postgres", move |notice| {
        kept.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(notice.clone());
    })
    .expect("connected");
    let answer = answered(
        &mut connection,
        "DO $$ BEGIN \
           RAISE WARNING 'careful' USING DETAIL = 'mind it', HINT = 'look', ERRCODE = '01000'; \
           RAISE NOTICE 'noted'; \
         END $$",
    );
    assert_eq!(answer.status(), Status::CommandOk);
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
    server.stop();
}

/// The payload a receiver panics with.
#[derive(Debug, PartialEq, Eq)]
struct Payload(u32);

/// Verifies: REQ-DATABASE-203. Technique: error guessing -- a receiver that
/// panics. Oracle: decision 0422 section 5.1 -- the panic does not unwind
/// into libpq; it is resumed with its payload once the call that heard the
/// notice has returned, and the connection serves on.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_receiver_s_panic_is_resumed_after_the_call_and_the_connection_serves_on() {
    let server = Postgres::start();
    let mut connection =
        logged_in(&server, "postgres", |_| panic_any(Payload(7))).expect("connected");
    let resumed = catch_unwind(AssertUnwindSafe(|| {
        connection.execute("DO $$ BEGIN RAISE NOTICE 'loud'; END $$")
    }))
    .expect_err("the receiver's panic is resumed");
    assert_eq!(resumed.downcast_ref::<Payload>(), Some(&Payload(7)));
    let answer = answered(&mut connection, "SELECT 2");
    assert_eq!(answer.value(0, 0), Some(Some(&b"2"[..])));
    server.stop();
}

/// Verifies: REQ-DATABASE-201. Technique: a worked example of each thread
/// verdict. Oracle: PostgreSQL 17's documentation, section 32.20 -- a
/// connection moved to another thread serves there; a result is read on
/// two threads at once, and after its connection is finished, as libpq's
/// notice hooks it carries stay live (section 32.13).
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_connection_serves_on_another_thread_and_a_result_outlives_it() {
    let server = Postgres::start();
    let connection = connected(&server);
    let (mut connection, answer) = std::thread::spawn(move || {
        let mut connection = connection;
        let answer = answered(&mut connection, "SELECT 'shared'");
        (connection, answer)
    })
    .join()
    .expect("the thread ends");
    drop(answered(&mut connection, "SELECT 1"));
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
    server.stop();
}

/// Verifies: REQ-DATABASE-201. Technique: error guessing -- the server ends
/// the connection in the middle of a command's rows. Oracle: libpq's
/// results as `PQgetResult()` reads them (section 32.4), the last of
/// which the connection answers: here libpq's own error for the closed
/// socket, after the server's 57P01, so of no SQLSTATE; and libpq's
/// states (section 32.2):
/// the connection fails, its transaction state is unknown, its message
/// says the server closed it, and a command after it is refused with
/// libpq's words.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_connection_the_server_ends_in_the_middle_of_a_result_fails_and_says_why() {
    let server = Postgres::start();
    let mut connection = connected(&server);
    let ended = answered(
        &mut connection,
        "SELECT g, CASE WHEN g = 3 THEN pg_terminate_backend(pg_backend_pid()) END \
         FROM generate_series(1, 100000) AS g",
    );
    assert_eq!(ended.status(), Status::FatalError);
    assert_eq!(ended.diagnostic().code(), None);
    assert_eq!(
        (connection.state(), connection.transaction()),
        (State::Failed, Transaction::Unknown)
    );
    let said = connection.message();
    assert!(
        said.contains("server closed the connection unexpectedly"),
        "{said}"
    );
    let Err(Error::Foreign(refused)) = connection.execute("SELECT 1") else {
        panic!("a command on a lost connection is refused");
    };
    assert_eq!(refused.call(), "PQsendQuery");
    assert!(!refused.text().is_empty(), "{refused}");
    server.stop();
}
