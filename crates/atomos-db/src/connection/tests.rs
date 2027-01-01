// SPDX-License-Identifier: Apache-2.0

//! Diesel's connection held to the bytes of PostgreSQL's protocol, as a
//! server the test plays sends them (`atomos_testkit::postgres_stand_in`):
//! a start and its refusals, a query's statement prepared once and run by
//! its name or sent whole, its rows read by index and by name, a count of
//! rows changed, every SQLSTATE Diesel names, an empty command and a
//! `COPY`, a query past its bound, a transaction committed, rolled back and
//! lost, and a notice said in the journal at its severity's priority. What
//! PostgreSQL itself answers is the oracle's (tests/postgresql.rs).

use std::borrow::Cow;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_journal::detail::Detail;
use atomos_journal::message::database::DATABASE_NOTICE;
use atomos_journal::{Detailed, Recorded, Sending};
use atomos_libpq::{State, Transaction};
use atomos_pgwire::backend::Status as Ready;
use atomos_testkit::postgres_stand_in::{
    Asked, Reply, StandIn, bare, complete, copy, data_row, fields, row_description,
};
use atomos_testkit::timeout::Timeout;
use diesel::connection::statement_cache::{PrepareForCache, PreparedStatement as _};
use diesel::connection::{
    CacheSize, InstrumentationEvent, SimpleConnection as _, TransactionDepthChange,
    TransactionManagerStatus,
};
// Diesel's trait, by which a transaction is run, where the connection's
// own type holds its name.
use diesel::Connection as _;
use diesel::pg::{FailedToLookupTypeError, PgMetadataCacheKey, PgMetadataLookup, PgTypeMetadata};
use diesel::prelude::*;
use diesel::result::{ConnectionError, DatabaseErrorKind, Error};
use diesel::sql_types::{Integer, Text};

use super::{Connection, DEBUG_NOTICE, KINDS, Statement, diesel_error, followed};

/// `int4`'s OID (`pg_type`).
const INT4: u32 = 23;

/// `text`'s OID.
const TEXT: u32 = 25;

/// A row read by its column's name.
#[derive(Debug, PartialEq, Eq, QueryableByName)]
struct Word {
    /// The column `word`.
    #[diesel(sql_type = Text)]
    word: String,
}

/// The parameters of a connection to `server`.
fn naming(server: &StandIn) -> [(&str, &str); 3] {
    [
        (
            "host",
            server.directory().to_str().expect("a UTF-8 directory"),
        ),
        ("user", "atomos"),
        ("dbname", "items"),
    ]
}

/// A connection to `server`, its notices sent to `journal`.
fn opened(server: &StandIn, journal: mpsc::Sender<Recorded>) -> Connection {
    bounded(server, Timeout::Answer.duration(), journal)
}

/// A connection to `server` whose every command is bounded by `within`,
/// its notices sent to `journal`.
fn bounded(server: &StandIn, within: Duration, journal: mpsc::Sender<Recorded>) -> Connection {
    Connection::open(
        &naming(server),
        Instant::now() + Timeout::Answer.duration(),
        within,
        Sending(journal),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What a connection to `server` says in a journal at debug while it runs
/// `command`, each entry once the server has ended.
fn heard_at_debug(server: StandIn, command: &str) -> Vec<Recorded> {
    let (journal, heard) = mpsc::channel();
    let mut connection = Connection::open(
        &naming(&server),
        Instant::now() + Timeout::Answer.duration(),
        Timeout::Answer.duration(),
        Detailed {
            journal: Sending(journal),
            detail: Detail::Debug,
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    connection.batch_execute(command).expect("answered");
    drop(connection);
    server.finish();
    heard.try_iter().collect()
}

/// A server that sets the time zone, then answers each other cycle by
/// `answers`, over one connection.
fn serving(answers: impl Fn(&Asked) -> Reply + Send + Sync + 'static) -> StandIn {
    StandIn::start(
        1,
        Box::new(move |asked| match asked.text() {
            Some("SET TIME ZONE 'UTC'") => Reply::Answer(complete("SET"), Ready::Idle),
            _ => answers(asked),
        }),
    )
}

/// An error of SQLSTATE `code`, the transaction left `status`.
fn refusal(code: &str, status: Ready) -> Reply {
    Reply::Answer(
        fields(b'E', &[(b'S', "ERROR"), (b'C', code), (b'M', "refused")]),
        status,
    )
}

/// A row of one `int4` in binary, `value`.
fn number(value: i32) -> Reply {
    let mut messages = row_description(&[("value", INT4, 1)]);
    messages.extend(data_row(&[Some(&value.to_be_bytes())]));
    messages.extend(complete("SELECT 1"));
    Reply::Answer(messages, Ready::Idle)
}

/// Verifies: REQ-DATABASE-206. Technique: equivalence partitioning of a
/// URL -- one libpq cannot read, one without a `connect_timeout`, one of
/// none, one past what a clock counts, one of a directory where no server
/// is, one of the server the test plays. Oracle: the specification -- a
/// wait for the connection is always bounded, so a URL that bounds none is
/// refused before anything is started; libpq's refusal is Diesel's
/// `BadConnection`; a connection made is set to UTC.
#[test]
fn a_connection_is_established_only_within_its_url_s_connect_timeout() {
    for url in [
        "postgresql://[::1",
        "host=/run/postgresql dbname=items",
        "host=/run/postgresql dbname=items connect_timeout=0",
        "host=/run/postgresql dbname=items connect_timeout=18446744073709551615",
    ] {
        let refused = <Connection as diesel::Connection>::establish(url).expect_err(url);
        assert!(
            matches!(refused, ConnectionError::InvalidConnectionUrl(_)),
            "{url}: {refused:?}"
        );
    }
    let seconds = Timeout::Answer.duration().as_secs();
    let nowhere = format!("host=/nonexistent/atomos-db dbname=items connect_timeout={seconds}");
    assert!(matches!(
        <Connection as diesel::Connection>::establish(&nowhere),
        Err(ConnectionError::BadConnection(said)) if said.contains("/nonexistent/atomos-db")
    ));
    let server = serving(|_| number(1));
    let url = format!(
        "host={} user=atomos dbname=items connect_timeout={seconds}",
        server.directory().display()
    );
    let mut connection = <Connection as diesel::Connection>::establish(&url)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(format!("{connection:?}").starts_with("Connection {"));
    connection.batch_execute("SELECT 1").expect("answered");
    drop(connection);
    let asked = server.finish();
    assert_eq!(asked[0], Asked::Query("SET TIME ZONE 'UTC'".to_owned()));
}

/// Verifies: REQ-DATABASE-211. Technique: boundary values -- a bound of
/// zero for every command. Oracle: the specification -- a bound no
/// command could meet is no bound, and is refused before a connection is
/// started, never a connection each of whose commands closes it.
#[test]
fn a_connection_whose_commands_have_a_bound_of_zero_is_not_opened() {
    let (journal, _) = mpsc::channel::<Recorded>();
    let refused = Connection::open(
        &[("host", "/nonexistent/atomos-db"), ("dbname", "items")],
        Instant::now() + Timeout::Answer.duration(),
        Duration::ZERO,
        Sending(journal),
    )
    .expect_err("refused");
    assert!(
        matches!(&refused, ConnectionError::BadConnection(said) if said.contains("bound")),
        "{refused:?}"
    );
}

/// Verifies: REQ-DATABASE-207, REQ-DATABASE-211. Technique: equivalence
/// partitioning of libpq's refusals of a command -- of a value it cannot
/// take, of a bound passed, of a connection closed, of a wait on its socket
/// that failed, of a bound the clock cannot count, of a start. Oracle: the
/// specification -- a value libpq cannot take is Diesel's error of a value;
/// every other refusal is Diesel's `DatabaseError`, of kind closed where
/// the connection is closed, so that a caller's retry of a lost connection
/// and a pool's check of a broken one read it as what it is.
#[test]
fn every_refusal_of_libpq_is_diesel_s_error_of_its_kind() {
    let closed = |refused| {
        matches!(
            diesel_error(State::Failed, refused),
            Error::DatabaseError(DatabaseErrorKind::ClosedConnection, _)
        )
    };
    assert!(closed(atomos_libpq::Error::Overdue {
        call: "PQsendQuery",
        within: Timeout::Answer.duration(),
    }));
    assert!(closed(atomos_libpq::Error::Closed("gone".to_owned())));
    assert!(closed(atomos_libpq::Error::Wait(
        atomos_syscall_process::Errno::NOMEM
    )));
    let served = |refused| diesel_error(State::Connected, refused);
    for refused in [
        atomos_libpq::Error::Within(Duration::MAX),
        atomos_libpq::Error::Refused("no".to_owned()),
    ] {
        let said = atomos_error::said(&refused);
        assert!(
            matches!(
                served(refused),
                Error::DatabaseError(DatabaseErrorKind::Unknown, _)
            ),
            "{said}"
        );
    }
    for refused in [
        atomos_libpq::Error::Parameters { count: 65_536 },
        atomos_libpq::Error::Length { length: 1 << 31 },
        atomos_libpq::Error::Types {
            types: 1,
            values: 2,
        },
    ] {
        let said = atomos_error::said(&refused);
        assert!(
            matches!(served(refused), Error::SerializationError(_)),
            "{said}"
        );
    }
}

/// Verifies: REQ-DATABASE-206. Technique: error guessing -- a server that
/// refuses the time zone. Oracle: Diesel's `CouldntSetupConfiguration`,
/// its error for a connection made and not set up.
#[test]
fn a_connection_whose_time_zone_is_refused_is_not_opened() {
    let server = StandIn::start(1, Box::new(|_| refusal("22023", Ready::Idle)));
    let (journal, _) = mpsc::channel::<Recorded>();
    let refused = Connection::open(
        &naming(&server),
        Instant::now() + Timeout::Answer.duration(),
        Timeout::Answer.duration(),
        Sending(journal),
    )
    .expect_err("refused");
    assert!(
        matches!(refused, ConnectionError::CouldntSetupConfiguration(_)),
        "{refused:?}"
    );
    server.finish();
}

/// Verifies: REQ-DATABASE-206. Technique: state transition of Diesel's
/// statement cache -- a statement prepared, run again by its name, the
/// cache then switched off -- and a query by name and a count of rows.
/// Oracle: PostgreSQL's protocol -- a cached statement is parsed once,
/// under its name, and bound by it after; one not cached is parsed unnamed
/// each time; every value binary -- and Diesel's reading of a row by its
/// column's name and of a command's count.
#[test]
fn a_query_s_statement_is_prepared_once_and_its_rows_read() {
    let server = serving(|asked| match asked.text() {
        Some("SELECT 'one' AS word") => {
            let mut messages = row_description(&[("word", TEXT, 1)]);
            messages.extend(data_row(&[Some(b"one")]));
            messages.extend(complete("SELECT 1"));
            Reply::Answer(messages, Ready::Idle)
        }
        Some("UPDATE items SET seen = true") => Reply::Answer(complete("UPDATE 3"), Ready::Idle),
        Some("CREATE TABLE seen ()") => Reply::Answer(complete("CREATE TABLE"), Ready::Idle),
        _ => number(42),
    });
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    let events = Arc::new(Mutex::new(0_usize));
    let counted = Arc::clone(&events);
    connection.set_instrumentation(move |_: InstrumentationEvent<'_>| {
        *counted.lock().unwrap_or_else(PoisonError::into_inner) += 1;
    });
    let query = diesel::select(41_i32.into_sql::<Integer>());
    for _ in 0..2 {
        assert_eq!(query.get_result::<i32>(&mut connection), Ok(42));
    }
    let words = diesel::sql_query("SELECT 'one' AS word").load::<Word>(&mut connection);
    assert_eq!(
        words,
        Ok(vec![Word {
            word: "one".to_owned()
        }])
    );
    let changed = diesel::sql_query("UPDATE items SET seen = true").execute(&mut connection);
    assert_eq!(changed, Ok(3));
    let made = diesel::sql_query("CREATE TABLE seen ()").execute(&mut connection);
    assert_eq!(made, Ok(0));
    connection.set_prepared_statement_cache_size(CacheSize::Disabled);
    assert_eq!(query.get_result::<i32>(&mut connection), Ok(42));
    assert!(*events.lock().unwrap_or_else(PoisonError::into_inner) >= 12);
    let _: &mut dyn diesel::connection::Instrumentation =
        diesel::Connection::instrumentation(&mut connection);
    drop(connection);
    let asked = server.finish();
    let cycles: Vec<(Option<&str>, &str, bool)> = asked
        .iter()
        .filter_map(|asked| match asked {
            Asked::Extended {
                parsed,
                statement,
                values,
                ..
            } if statement.is_empty() || statement.starts_with("atomos_db_") => Some((
                parsed.as_deref(),
                statement.as_str(),
                values.iter().all(|(format, _)| *format == 1),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(cycles.first().map(|cycle| cycle.1), Some("atomos_db_1"));
    assert_eq!(
        cycles
            .iter()
            .filter(|(parsed, statement, binary)| *parsed == Some("SELECT $1")
                && *statement == "atomos_db_1"
                && *binary)
            .count(),
        3,
        "prepared, then run twice by its name: {asked:?}"
    );
    assert_eq!(
        cycles.last(),
        Some(&(Some("SELECT $1"), "", true)),
        "{asked:?}"
    );
}

/// Verifies: REQ-DATABASE-207. Technique: equivalence partitioning -- each
/// SQLSTATE Diesel names a kind of, one it names none of, an error without
/// a message, and a command libpq refuses before sending it. Oracle:
/// PostgreSQL 17's documentation, appendix A, and Diesel's
/// `DatabaseErrorKind`: each code its kind, the error's fields as the
/// server sent them.
#[test]
fn every_sqlstate_diesel_names_is_its_kind_and_the_server_s_fields_are_kept() {
    let server = serving(|asked| match asked.text() {
        Some("silent") => Reply::Answer(fields(b'E', &[(b'C', "XX000")]), Ready::Idle),
        Some("fields") => Reply::Answer(
            fields(
                b'E',
                &[
                    (b'S', "ERROR"),
                    (b'C', "23505"),
                    (b'M', "duplicate key"),
                    (b'D', "Key (id)=(1) already exists."),
                    (b'H', "Mind the key."),
                    (b'P', "12"),
                    (b't', "items"),
                    (b'c', "id"),
                    (b'n', "items_pkey"),
                ],
            ),
            Ready::Idle,
        ),
        Some(code) => refusal(code, Ready::Idle),
        None => number(0),
    });
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    for (code, kind) in KINDS
        .iter()
        .copied()
        .chain([("42601", DatabaseErrorKind::Unknown)])
    {
        let Err(Error::DatabaseError(found, information)) = connection.batch_execute(code) else {
            panic!("{code} is refused");
        };
        assert_eq!((found, information.message()), (kind, "refused"), "{code}");
        assert_eq!(
            information
                .sqlstate()
                .map(|state| state.as_str().to_owned()),
            Some(code.to_owned())
        );
    }
    let Err(Error::DatabaseError(_, silent)) = connection.batch_execute("silent") else {
        panic!("refused");
    };
    assert_eq!(silent.message(), "an error without a message");
    let Err(Error::DatabaseError(kind, said)) = connection.batch_execute("fields") else {
        panic!("refused");
    };
    assert_eq!(kind, DatabaseErrorKind::UniqueViolation);
    assert_eq!(
        (said.details(), said.hint(), said.statement_position()),
        (
            Some("Key (id)=(1) already exists."),
            Some("Mind the key."),
            Some(12)
        )
    );
    assert_eq!(
        (
            said.table_name(),
            said.column_name(),
            said.constraint_name()
        ),
        (Some("items"), Some("id"), Some("items_pkey"))
    );
    assert!(matches!(
        connection.batch_execute("SELECT '\0'"),
        Err(Error::SerializationError(_))
    ));
    drop(connection);
    server.finish();
}

/// Verifies: REQ-DATABASE-207, REQ-DATABASE-211. Technique: error
/// guessing -- an empty command and a `COPY` out of the server. Oracle:
/// the specification -- neither is a result Diesel reads, so each is an
/// error; after the empty command the connection serves on, and a `COPY`,
/// which leaves libpq's connection in no state to send a command, closes
/// it, an error of a closed connection then and for every command after.
#[test]
fn an_empty_command_is_an_error_and_a_copy_closes_the_connection() {
    let server = serving(|asked| match asked.text() {
        Some("") => Reply::Answer(bare(b'I'), Ready::Idle),
        Some("COPY items TO STDOUT") => {
            let mut messages = copy(b'H');
            messages.extend(bare(b'c'));
            messages.extend(complete("COPY 0"));
            Reply::Answer(messages, Ready::Idle)
        }
        _ => number(7),
    });
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    assert!(matches!(
        connection.batch_execute(""),
        Err(Error::DatabaseError(DatabaseErrorKind::Unknown, _))
    ));
    assert_eq!(
        diesel::select(7_i32.into_sql::<Integer>()).get_result::<i32>(&mut connection),
        Ok(7)
    );
    let copied = connection.batch_execute("COPY items TO STDOUT");
    assert!(
        matches!(&copied, Err(Error::DatabaseError(DatabaseErrorKind::ClosedConnection, said))
            if said.message().contains("COPY")),
        "{copied:?}"
    );
    assert!(matches!(
        diesel::select(7_i32.into_sql::<Integer>()).get_result::<i32>(&mut connection),
        Err(Error::DatabaseError(DatabaseErrorKind::ClosedConnection, _))
    ));
    drop(connection);
    // The time zone, the empty command, the statement prepared and run,
    // and the `COPY`; nothing after it.
    assert_eq!(server.finish().len(), 5);
}

/// Verifies: REQ-DATABASE-208, REQ-DATABASE-211. Technique: fault
/// injection -- the server stops answering in the middle of a query's rows
/// inside a transaction. Oracle: the specification -- the query past its
/// bound is an error of a closed connection, the connection is closed and
/// never used again, and Diesel's transaction manager is broken, as for a
/// connection lost.
#[test]
fn a_query_past_its_bound_closes_the_connection_and_breaks_the_manager() {
    let server = serving(|asked| {
        if asked.text() == Some("BEGIN") {
            return Reply::Answer(complete("BEGIN"), Ready::Transaction);
        }
        let mut messages = row_description(&[("value", INT4, 1)]);
        messages.extend(data_row(&[Some(&1_i32.to_be_bytes())]));
        Reply::Stall(messages)
    });
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = bounded(&server, Timeout::Answer.duration() / 10, journal);
    let failed = connection.transaction(|connection| {
        diesel::select(1_i32.into_sql::<Integer>()).get_result::<i32>(connection)
    });
    assert!(
        matches!(&failed, Err(Error::DatabaseError(DatabaseErrorKind::ClosedConnection, said))
            if said.message().contains("the connection is closed")),
        "{failed:?}"
    );
    assert!(matches!(
        connection.transaction::<(), Error, _>(|_| Ok(())),
        Err(Error::BrokenTransactionManager)
    ));
    assert!(matches!(
        connection.batch_execute("SELECT 1"),
        Err(Error::DatabaseError(DatabaseErrorKind::ClosedConnection, _))
    ));
    drop(connection);
    server.finish();
}

/// Verifies: REQ-DATABASE-208. Technique: state transition -- a transaction
/// committed, one rolled back, a `COMMIT` the server refuses, a transaction
/// begun by hand that fails outside Diesel's count, and a connection lost.
/// Oracle: libpq's transaction status (section 32.2) and Diesel's
/// transaction manager: a transaction ended on the server ends in Diesel's
/// count, a failure where the two disagree breaks the manager until the
/// server stands idle, and a lost connection breaks it for good, its
/// errors of kind closed.
#[test]
fn diesel_s_transactions_follow_where_the_server_says_the_connection_stands() {
    let server = serving(|asked| match asked.text() {
        Some("BEGIN" | "INSERT 1") => Reply::Answer(complete("BEGIN"), Ready::Transaction),
        Some("COMMIT" | "ROLLBACK") => Reply::Answer(complete("COMMIT"), Ready::Idle),
        Some("INSERT 2") => refusal("23505", Ready::Failed),
        Some("COMMIT 40001") => refusal("40001", Ready::Idle),
        Some("lost") => Reply::Close(row_description(&[("value", INT4, 1)])),
        _ => number(1),
    });
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    let committed = connection.transaction(|connection| connection.batch_execute("INSERT 1"));
    assert_eq!(committed, Ok(()));
    let rolled_back: Result<(), Error> =
        connection.transaction(|connection| connection.batch_execute("INSERT 2"));
    assert!(matches!(
        rolled_back,
        Err(Error::DatabaseError(DatabaseErrorKind::UniqueViolation, _))
    ));
    connection.batch_execute("BEGIN").expect("begun");
    assert!(connection.batch_execute("INSERT 2").is_err());
    // Diesel's `PartialEq` holds two `BrokenTransactionManager`s unequal:
    // matched by the variant.
    assert!(matches!(
        connection.transaction(|_| Ok::<_, Error>(())),
        Err(Error::BrokenTransactionManager)
    ));
    connection.batch_execute("ROLLBACK").expect("rolled back");
    assert_eq!(connection.transaction(|_| Ok::<_, Error>(())), Ok(()));
    // libpq's own words, the error having no field of a server's.
    match connection.batch_execute("lost") {
        Err(Error::DatabaseError(DatabaseErrorKind::ClosedConnection, said)) => assert!(
            said.message().contains("server closed the connection"),
            "{}",
            said.message()
        ),
        lost => panic!("{lost:?}"),
    }
    assert!(matches!(
        diesel::select(1_i32.into_sql::<Integer>()).get_result::<i32>(&mut connection),
        Err(Error::DatabaseError(DatabaseErrorKind::ClosedConnection, _))
    ));
    // Diesel's `PartialEq` holds two `BrokenTransactionManager`s unequal:
    // matched by the variant.
    assert!(matches!(
        connection.transaction(|_| Ok::<_, Error>(())),
        Err(Error::BrokenTransactionManager)
    ));
    drop(connection);
    let asked: Vec<Option<String>> = server
        .finish()
        .iter()
        .map(|asked| asked.text().map(str::to_owned))
        .collect();
    let rollbacks = asked
        .iter()
        .filter(|text| text.as_deref() == Some("ROLLBACK"))
        .count();
    assert_eq!(rollbacks, 2, "{asked:?}");
}

/// Verifies: REQ-DATABASE-208. Technique: state transition -- a
/// transaction within a transaction that fails, the outer one going on.
/// Oracle: PostgreSQL's protocol -- the `ReadyForQuery` after the failure
/// says the transaction failed, the one after the rollback to its
/// savepoint that it stands again -- and Diesel's transaction manager: the
/// inner transaction is rolled back to its savepoint alone, and the outer
/// one commits.
#[test]
fn a_failed_inner_transaction_is_rolled_back_to_its_savepoint_alone() {
    let server = serving(|asked| match asked.text() {
        Some("BEGIN") => Reply::Answer(complete("BEGIN"), Ready::Transaction),
        Some(text) if text.starts_with("SAVEPOINT ") => {
            Reply::Answer(complete("SAVEPOINT"), Ready::Transaction)
        }
        Some(text) if text.starts_with("ROLLBACK TO SAVEPOINT ") => {
            Reply::Answer(complete("ROLLBACK"), Ready::Transaction)
        }
        Some("INSERT 2") => refusal("23505", Ready::Failed),
        Some("INSERT 1") => Reply::Answer(complete("INSERT 0 1"), Ready::Transaction),
        Some("COMMIT") => Reply::Answer(complete("COMMIT"), Ready::Idle),
        _ => refusal("XX000", Ready::Idle),
    });
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    let outer = connection.transaction(|connection| {
        let inner: Result<(), Error> =
            connection.transaction(|connection| connection.batch_execute("INSERT 2"));
        assert!(matches!(
            inner,
            Err(Error::DatabaseError(DatabaseErrorKind::UniqueViolation, _))
        ));
        connection.batch_execute("INSERT 1")
    });
    assert_eq!(outer, Ok(()));
    drop(connection);
    let asked: Vec<String> = server
        .finish()
        .iter()
        .filter_map(|asked| asked.text().map(str::to_owned))
        .collect();
    assert_eq!(
        asked,
        [
            "SET TIME ZONE 'UTC'",
            "BEGIN",
            "SAVEPOINT diesel_savepoint_1",
            "INSERT 2",
            "ROLLBACK TO SAVEPOINT diesel_savepoint_1",
            "INSERT 1",
            "COMMIT"
        ]
    );
}

/// Verifies: REQ-DATABASE-208. Technique: error guessing -- a `COMMIT` the
/// server refuses and so ends. Oracle: PostgreSQL's protocol -- the
/// `ReadyForQuery` after it is idle -- and Diesel's transaction manager:
/// the transaction has ended, so a next one begins anew.
#[test]
fn a_commit_the_server_refuses_ends_the_transaction() {
    let server = serving(|asked| match asked.text() {
        Some("BEGIN") => Reply::Answer(complete("BEGIN"), Ready::Transaction),
        Some("COMMIT") => refusal("40001", Ready::Idle),
        _ => Reply::Answer(complete("INSERT 0 1"), Ready::Transaction),
    });
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    for _ in 0..2 {
        let refused = connection.transaction(|connection| connection.batch_execute("INSERT 1"));
        assert!(
            matches!(
                refused,
                Err(Error::DatabaseError(
                    DatabaseErrorKind::SerializationFailure,
                    _
                ))
            ),
            "{refused:?}"
        );
    }
    drop(connection);
    let begun = server
        .finish()
        .iter()
        .filter(|asked| asked.text() == Some("BEGIN"))
        .count();
    assert_eq!(begun, 2);
}

/// Verifies: REQ-DATABASE-209. Technique: equivalence
/// partitioning of a notice's severity -- each libpq hands on --, a
/// notice without a SQLSTATE, and fields of no form PostgreSQL sends.
/// Oracle: decision 0118's journal: each notice
/// is one entry of the catalogue's `database-notice`, at its severity's
/// priority, its severity and SQLSTATE fields of its own where it has
/// them, but one of `DEBUG`, which is a debug line of the journal's own,
/// its text a constant and its facts the same fields (decision 0352), said
/// in a journal at debug; and D-20261231-0708: its text names it by its code, or says it
/// has none, and no entry holds the server's message -- nor a code that is
/// no SQLSTATE's form or a severity none of PostgreSQL's, which the server
/// is no more trusted to send (decision 0422 section 6).
#[test]
fn every_notice_is_said_in_the_journal_at_its_severity_s_priority() {
    let server = serving(|_| {
        let mut messages = Vec::new();
        for severity in ["WARNING", "INFO", "LOG", "DEBUG", "NOTICE"] {
            messages.extend(fields(
                b'N',
                &[
                    (b'S', severity),
                    (b'V', severity),
                    (b'C', "01000"),
                    (b'M', "a peer's words"),
                ],
            ));
        }
        messages.extend(fields(b'N', &[(b'M', "bare")]));
        // Fields no PostgreSQL sends: a code of words and a line, a code
        // in lower case, and a severity of words.
        messages.extend(fields(
            b'N',
            &[
                (b'S', "WARNING"),
                (b'V', "WARNING"),
                (b'C', "a peer\nsays"),
                (b'M', "a peer's words"),
            ],
        ));
        messages.extend(fields(
            b'N',
            &[
                (b'S', "a peer's severity"),
                (b'V', "a peer's severity"),
                (b'C', "01a00"),
                (b'M', "a peer's words"),
            ],
        ));
        messages.extend(complete("DO"));
        Reply::Answer(messages, Ready::Idle)
    });
    let said = heard_at_debug(server, "DO");
    assert_eq!(
        said.iter()
            .map(|entry| (entry.priority.word(), entry.message))
            .collect::<Vec<_>>(),
        [
            ("warning", Some(&DATABASE_NOTICE)),
            ("info", Some(&DATABASE_NOTICE)),
            ("info", Some(&DATABASE_NOTICE)),
            ("debug", None),
            ("notice", Some(&DATABASE_NOTICE)),
            ("notice", Some(&DATABASE_NOTICE)),
            ("warning", Some(&DATABASE_NOTICE)),
            ("notice", Some(&DATABASE_NOTICE))
        ]
    );
    assert_eq!(
        (said[3].text.as_str(), &said[3].fields[..]),
        (
            DEBUG_NOTICE,
            &[
                ("ATOMOS_DATABASE_SEVERITY".to_owned(), "DEBUG".to_owned()),
                ("ATOMOS_DATABASE_SQLSTATE".to_owned(), "01000".to_owned())
            ][..]
        )
    );
    assert_eq!(
        said[0].fields,
        [
            ("ATOMOS_DATABASE_SEVERITY".to_owned(), "WARNING".to_owned()),
            ("ATOMOS_DATABASE_SQLSTATE".to_owned(), "01000".to_owned())
        ]
    );
    assert_eq!(
        (
            said[0].text.as_str(),
            said[5].text.as_str(),
            said[5].fields.len()
        ),
        ("notice of SQLSTATE 01000", "notice of no SQLSTATE", 0)
    );
    assert_eq!(
        (
            said[6].text.as_str(),
            said[7].text.as_str(),
            said[7].fields.len()
        ),
        ("notice of no SQLSTATE", "notice of no SQLSTATE", 0)
    );
    assert_eq!(
        said[6].fields,
        [("ATOMOS_DATABASE_SEVERITY".to_owned(), "WARNING".to_owned())]
    );
    for entry in &said {
        assert!(
            ["a peer", "bare", "01a00"].iter().all(|words| {
                !entry.text.contains(words)
                    && entry.fields.iter().all(|(_, value)| !value.contains(words))
            }),
            "the server's message is recorded: {entry:?}"
        );
    }
}

/// Verifies: REQ-DATABASE-206. Technique: worked examples -- a statement of
/// each kind, and a type whose OID was not found. Oracle: Diesel's
/// `PreparedStatement` -- a statement's count of parameters -- and its
/// `SerializationError` for a type it could not look up.
#[test]
fn a_statement_counts_its_parameters_and_a_type_not_found_is_refused() {
    let named = Statement::Named {
        name: "atomos_db_1".to_owned(),
        count: 2,
    };
    let unnamed = Statement::Unnamed {
        command: "SELECT $1".to_owned(),
        types: vec![INT4],
    };
    assert_eq!((named.parameter_count(), unnamed.parameter_count()), (2, 1));
    let server = serving(|_| number(1));
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    let missing = PgTypeMetadata::from_result(Err(FailedToLookupTypeError::new(
        PgMetadataCacheKey::new(None, Cow::Borrowed("absent")),
    )));
    let refused = Statement::prepare(
        &mut connection.libpq,
        "SELECT $1",
        PrepareForCache::No,
        &[missing],
    );
    assert!(
        matches!(refused, Err(Error::SerializationError(_))),
        "{refused:?}"
    );
    drop(connection);
    server.finish();
}

/// Verifies: REQ-DATABASE-208. Technique: decision table -- the two rows
/// no command's end reaches through a server: a command still under way,
/// and an open transaction after a command that failed while Diesel's
/// manager counts one. Oracle: Diesel 2.4.1's
/// `update_transaction_manager_status()` -- in both, the manager is left as
/// it stands: its depth, and no rollback asked.
#[test]
fn a_command_under_way_or_failed_in_an_open_transaction_leaves_the_manager_as_it_stands() {
    let mut idle = TransactionManagerStatus::default();
    for failed in [false, true] {
        followed(Transaction::Active, failed, &mut idle);
        assert_eq!(idle.transaction_depth().ok(), Some(None), "{failed}");
    }
    let mut open = TransactionManagerStatus::default();
    let TransactionManagerStatus::Valid(valid) = &mut open else {
        panic!("a manager begins valid");
    };
    valid
        .change_transaction_depth(TransactionDepthChange::IncreaseDepth)
        .expect("a transaction begun");
    for transaction in [Transaction::Active, Transaction::Open] {
        followed(transaction, true, &mut open);
        let TransactionManagerStatus::Valid(valid) = &open else {
            panic!("{transaction:?}: the manager is broken");
        };
        assert_eq!(
            valid.in_transaction.as_ref().map(|within| {
                (
                    within.transaction_depth.get(),
                    within.requires_rollback_maybe_up_to_top_level,
                )
            }),
            Some((1, false)),
            "{transaction:?}"
        );
    }
}

/// Verifies: REQ-DATABASE-206. Technique: a worked example -- a type
/// looked up by its name through Diesel, twice. Oracle: Diesel 2.4.1's
/// `PgMetadataLookup` (`src/pg/metadata_lookup.rs`) -- the type's OIDs as
/// the catalogue answers them, asked of the server once and then kept in
/// the connection's cache.
#[test]
fn a_type_looked_up_by_its_name_is_asked_once_and_kept() {
    /// `oid`'s OID (`pg_type`).
    const OID: u32 = 26;
    let server = serving(|asked| match asked.text() {
        Some(text) if text.contains("pg_type") => {
            let mut messages = row_description(&[("oid", OID, 1), ("typarray", OID, 1)]);
            messages.extend(data_row(&[
                Some(&23_u32.to_be_bytes()),
                Some(&1007_u32.to_be_bytes()),
            ]));
            messages.extend(complete("SELECT 1"));
            Reply::Answer(messages, Ready::Idle)
        }
        _ => number(1),
    });
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    for _ in 0..2 {
        let looked_up = PgMetadataLookup::lookup_type(&mut connection, "int4", None);
        assert_eq!(
            (looked_up.oid().ok(), looked_up.array_oid().ok()),
            (Some(23), Some(1007))
        );
    }
    drop(connection);
    let asked = server.finish();
    let lookups = asked
        .iter()
        .filter(|asked| {
            matches!(asked, Asked::Extended { executed: true, .. })
                && asked.text().is_some_and(|text| text.contains("pg_type"))
        })
        .count();
    assert_eq!(lookups, 1, "{asked:?}");
}
