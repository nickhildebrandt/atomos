// SPDX-License-Identifier: Apache-2.0

//! `atomos-db` held to PostgreSQL 17 itself, as Debian packages it, pinned
//! and laid over the machine's (decision 0077): a database prepared by its
//! statements, the pooler's event trigger in the template, every SQLSTATE
//! of the Access Standard's table provoked and answered (DAS-802), a
//! migration's statement outside a transaction, a document through a real
//! `jsonb` column, and the ledger's replica append-only.
//!
//! The tests speak to the server through the oracle's own connection
//! (`atomos_testkit_oracles::postgres`), not through Diesel's: Diesel's connection
//! is libpq's, which atomos binds itself (D-20261227-1953-5), and
//! what is held here is the SQL and the server's answers, which no client
//! changes.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use atomos_db::document::{Document, Documented, LARGEST, printed_length};
use atomos_db::failure::{self, Attempt, Commit, Decision, Problem, Record, Side, Sqlstate};
use atomos_db::ledger::Ledger;
use atomos_db::migration::{Embedded, Migrations, Refusal};
use atomos_db::name::{Application, Database, Word};
use atomos_db::preparation::{self, Actor, Kind, Preparation, Statement};
use atomos_pgwire::frame;
use atomos_pgwire::frontend;
use atomos_testkit_oracles::postgres::{
    Connection, Format, Postgres, SUPERUSER, Said, errors, notices, notifications, rows,
};
use proptest::prelude::{Strategy, any, prop_assert_eq};
use proptest::test_runner::TestRunner;
use serde::{Deserialize, Serialize};

/// `sql` run, each statement of it, without an error.
fn run(connection: &mut Connection, sql: &str) -> Vec<Said> {
    let said = connection.query(sql);
    assert_eq!(errors(&said), Vec::new(), "{sql}");
    said
}

/// `sql` refused: the fields of its error.
fn refused(connection: &mut Connection, sql: &str) -> BTreeMap<u8, String> {
    let said = connection.query(sql);
    errors(&said)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("{sql} is refused"))
}

/// The one value `sql` answers, as text.
fn value(connection: &mut Connection, sql: &str) -> String {
    let said = run(connection, sql);
    let value = rows(&said)
        .into_iter()
        .next()
        .and_then(|row| row.into_iter().next())
        .flatten()
        .unwrap_or_else(|| panic!("{sql} answers a value"));
    String::from_utf8(value).expect("text")
}

/// What the server says on `connection` until it closes it: the error it
/// ends a session with.
fn last_words(connection: &mut Connection) -> BTreeMap<u8, String> {
    errors(&to_the_end(connection))
        .into_iter()
        .next()
        .expect("the server says why it ends the session")
}

/// Every message `connection` reads until the server closes it.
fn to_the_end(connection: &mut Connection) -> Vec<Said> {
    let mut bytes = Vec::new();
    while let Some(more) = connection.try_receive() {
        bytes.extend(more);
    }
    let mut said = Vec::new();
    let mut rest = &bytes[..];
    while let frame::Next::Whole(message) = frame::next(rest, frame::LONGEST).expect("frames") {
        said.push((message.tag, message.body.to_vec()));
        rest = &rest[message.size()..];
    }
    said
}

/// The server's version, as `server_version_num` says it.
fn version(connection: &mut Connection) -> u32 {
    value(connection, "SHOW server_version_num")
        .parse()
        .expect("a number")
}

/// `statements`, each run by its actor -- the instance manager as the
/// superuser, the migrator and the owner as a migrator's session, which
/// acts as the owner from its start, the runtime as itself -- those of one
/// actor in order in one session, a new one for each actor.
fn prepared(server: &Postgres, application: &Application, statements: &[Statement]) {
    for run_of_one in statements.chunk_by(|one, next| one.actor == next.actor) {
        let user = match run_of_one[0].actor {
            Actor::InstanceManager => SUPERUSER.to_owned(),
            Actor::Migrator | Actor::Owner => application.migrator(),
            Actor::Runtime => application.runtime(),
        };
        let (mut connection, _) = server.connect(&user, &run_of_one[0].database);
        for statement in run_of_one {
            run(&mut connection, &statement.sql);
        }
    }
}

/// What CloudNativePG makes from the manifests (DAS-107) for the workload
/// `workload`: the application's three roles, its database, owned by the
/// superuser, and its schema, owned by its owner, each named by the one
/// derivation -- then the preparation of `kind`.
fn database(server: &Postgres, workload: &str, kind: Kind) -> Preparation {
    let application = Application::new(workload).expect("a name");
    let name = application.schema().to_owned();
    let preparation = Preparation {
        application: application.clone(),
        database: Database::new(&name).expect("a name"),
        kind,
    };
    let (mut superuser, _) = server.connect(SUPERUSER, "postgres");
    run(
        &mut superuser,
        &format!(
            "CREATE ROLE {owner} NOLOGIN; CREATE ROLE {migrator} LOGIN; \
             CREATE ROLE {runtime} LOGIN; GRANT {owner} TO {migrator} WITH INHERIT FALSE, SET TRUE",
            owner = application.owner(),
            migrator = application.migrator(),
            runtime = application.runtime(),
        ),
    );
    run(&mut superuser, &format!("CREATE DATABASE {name}"));
    let (mut inside, _) = server.connect(SUPERUSER, &name);
    run(
        &mut inside,
        &format!("CREATE SCHEMA {name} AUTHORIZATION {}", application.owner()),
    );
    prepared(server, &application, &preparation.database());
    prepared(server, &application, &preparation.roles());
    preparation
}

/// Verifies: REQ-DATABASE-192, REQ-DATABASE-193, REQ-DATABASE-194.
/// Technique: state transition: a cluster's template prepared, a database
/// made from it and prepared, each role's session then; and the breaker, a
/// database made without the template. Oracle: PostgreSQL 17 itself --
/// `current_user` and `session_user`, `search_path`, the database's
/// privileges, and the notification the pooler listens for (decision
/// 0158), delivered at commit with the database's name.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_database_prepared_by_its_statements_is_as_the_standards_say() {
    let server = Postgres::start();
    prepared(
        &server,
        &Application::new("unused").expect("a name"),
        &preparation::template(),
    );
    let service = database(&server, "people", Kind::Service);
    let application = &service.application;
    // The update's step runs it before every migration: a second time
    // changes nothing, though the migrator now acts as the owner.
    prepared(&server, application, &service.roles());

    // The migrator acts as the owner from its session's start, and every
    // login finds the application's schema first.
    let (mut migrator, _) = server.connect(&application.migrator(), "people");
    assert_eq!(
        value(&mut migrator, "SELECT current_user || ' ' || session_user"),
        "people_owner people_migrator"
    );
    let (mut runtime, _) = server.connect(&application.runtime(), "people");
    assert_eq!(value(&mut runtime, "SHOW search_path"), "people, public");
    assert_eq!(value(&mut migrator, "SHOW search_path"), "people, public");

    // PUBLIC holds no CONNECT: a role of no application is refused.
    let (mut superuser, _) = server.connect(SUPERUSER, "postgres");
    run(&mut superuser, "CREATE ROLE stranger LOGIN");
    let refusal = server
        .try_log_in(&atomos_pgwire::startup::Startup {
            version: atomos_pgwire::startup::Version::V3_0,
            parameters: vec![
                ("user".to_owned(), "stranger".to_owned()),
                ("database".to_owned(), "people".to_owned()),
            ],
        })
        .expect_err("refused");
    assert_eq!(refusal[&b'C'], "42501");
    assert_eq!(
        value(
            &mut superuser,
            "SELECT has_database_privilege('public', 'people', 'CONNECT')::text \
             || has_database_privilege('public', 'people', 'TEMPORARY')::text"
        ),
        "falsefalse"
    );

    // Every change of the catalogue is told to the pooler, whoever makes
    // it, with the database's name, once the change commits.
    let (mut listener, _) = server.connect(SUPERUSER, "people");
    run(&mut listener, "LISTEN atomos_catalogue");
    run(
        &mut migrator,
        "CREATE TABLE people.person (id bigint PRIMARY KEY)",
    );
    let said = run(&mut listener, "SELECT 1");
    assert_eq!(
        notifications(&said),
        [("atomos_catalogue".to_owned(), "people".to_owned())]
    );
    run(&mut runtime, "SELECT count(*) FROM pg_catalog.pg_class");
    assert_eq!(notifications(&run(&mut listener, "SELECT 1")), []);

    // The breaker: a database not made from the template tells nothing.
    run(&mut superuser, "CREATE DATABASE bare TEMPLATE template0");
    let (mut bare, _) = server.connect(SUPERUSER, "bare");
    run(&mut bare, "LISTEN atomos_catalogue");
    run(&mut bare, "CREATE TABLE t (id bigint)");
    assert_eq!(notifications(&run(&mut bare, "SELECT 1")), []);
    // Which the owner's step sees, and warns of.
    assert_eq!(value(&mut bare, preparation::EVENT_TRIGGER_HELD), "0");
    assert_eq!(value(&mut migrator, preparation::EVENT_TRIGGER_HELD), "1");

    // A user's application, `my-shop`, its roles the configuration's: the
    // owner's objects granted to the runtime by default, no function to
    // PUBLIC, idle transactions bounded.
    let workload = database(&server, "my-shop", Kind::Workload);
    assert_eq!(
        workload.application.migrator(),
        atomos_database_terms::role("my-shop", "migrator")
    );
    let (mut owner, _) = server.connect(&workload.application.migrator(), "my_shop");
    run(
        &mut owner,
        "CREATE TABLE my_shop.item (id bigint PRIMARY KEY); \
         CREATE FUNCTION my_shop.one() RETURNS integer LANGUAGE sql AS 'SELECT 1'",
    );
    let (mut runtime, _) = server.connect(&workload.application.runtime(), "my_shop");
    run(&mut runtime, "INSERT INTO item VALUES (1); SELECT one()");
    assert_eq!(
        value(&mut runtime, "SHOW idle_in_transaction_session_timeout"),
        "1min"
    );
    let (mut inside, _) = server.connect(SUPERUSER, "my_shop");
    assert_eq!(
        value(
            &mut inside,
            "SELECT has_function_privilege('public', 'my_shop.one()', 'EXECUTE')::text"
        ),
        "false"
    );
    server.stop();
}

/// The decision on `fields`, an error of a first attempt whose commit was
/// not sent, with a second second left.
fn decided(fields: &BTreeMap<u8, String>, side: Option<Side>) -> Decision {
    let state = Sqlstate::new(&fields[&b'C']).expect("a SQLSTATE");
    let attempt = Attempt {
        number: 1,
        left: failure::PAUSE * 100,
        draw: 0,
    };
    failure::decide(state, side, Commit::Unsent, attempt)
}

/// The answer `problem`, recorded as `record`.
fn answer(problem: Problem, record: Record) -> Decision {
    Decision::Answer { problem, record }
}

/// An error provoked: the SQLSTATE the table's row names, the error's
/// fields, the side of a foreign key its statement wrote, and the table's
/// answer.
type Provoked = (&'static str, BTreeMap<u8, String>, Option<Side>, Decision);

/// The whole transaction again on the same connection.
fn again(connection: failure::Connection) -> Decision {
    Decision::Retry {
        after: Duration::ZERO,
        connection,
    }
}

/// The constraints' violations, each a statement of `first`'s.
fn violated(first: &mut Connection) -> Vec<Provoked> {
    let mut provoked = Vec::new();
    let fields = refused(first, "INSERT INTO taken VALUES (1, 1)");
    provoked.push((
        "23505",
        fields,
        None,
        answer(Problem::AlreadyExists, Record::Answer),
    ));
    let fields = refused(first, "INSERT INTO booked VALUES ('[3,8)')");
    provoked.push((
        "23P01",
        fields,
        None,
        answer(Problem::AlreadyExists, Record::Answer),
    ));

    // A foreign key's error names the referring table both ways: the side
    // is the statement's.
    let referring = refused(first, "INSERT INTO child VALUES (9)");
    let referred = refused(first, "DELETE FROM parent WHERE id = 1");
    assert_eq!(
        (&referring[&b't'], &referring[&b'n']),
        (&referred[&b't'], &referred[&b'n'])
    );
    provoked.push((
        "23503",
        referring,
        Some(Side::Referring),
        answer(Problem::ReferenceNotFound, Record::Answer),
    ));
    provoked.push((
        "23503",
        referred,
        Some(Side::Referred),
        answer(Problem::StillReferredTo, Record::Answer),
    ));
    // RESTRICT's own SQLSTATE is 18's; 17 answers it as any foreign key.
    let restrict = if version(first) >= 180_000 {
        "23001"
    } else {
        "23503"
    };
    let fields = refused(first, "DELETE FROM parent WHERE id = 2");
    provoked.push((
        restrict,
        fields,
        Some(Side::Referred),
        answer(Problem::StillReferredTo, Record::Answer),
    ));

    let fields = refused(first, "INSERT INTO taken VALUES (3, 0)");
    provoked.push((
        "23514",
        fields,
        None,
        answer(Problem::Internal, Record::Defect),
    ));
    let fields = refused(first, "INSERT INTO taken VALUES (3, NULL)");
    provoked.push((
        "23502",
        fields,
        None,
        answer(Problem::Internal, Record::Defect),
    ));
    let fields = refused(first, "BEGIN READ ONLY; INSERT INTO taken VALUES (4, 1)");
    provoked.push((
        "25006",
        fields,
        None,
        answer(Problem::Unavailable, Record::Answer),
    ));
    run(first, "ROLLBACK");
    let fields = refused(first, "SELECT * FROM nowhere");
    provoked.push((
        "42P01",
        fields,
        None,
        answer(Problem::Internal, Record::Unclassified),
    ));
    provoked
}

/// The waits past their bounds and the conflicts of `first` and `second`.
fn contended(first: &mut Connection, second: &mut Connection) -> Vec<Provoked> {
    let mut provoked = Vec::new();
    run(first, "BEGIN; LOCK TABLE taken");
    let fields = refused(second, "SET lock_timeout = '10ms'; LOCK TABLE taken");
    provoked.push(("55P03", fields, None, answer(Problem::Busy, Record::Answer)));
    run(first, "ROLLBACK");
    let fields = refused(
        second,
        "SET statement_timeout = '10ms'; SELECT pg_sleep(10)",
    );
    provoked.push((
        "57014",
        fields,
        None,
        answer(Problem::Internal, Record::Defect),
    ));
    run(second, "RESET statement_timeout; RESET lock_timeout");

    // A transaction that conflicts, and two that wait on each other.
    run(
        first,
        "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT n FROM taken WHERE id = 1",
    );
    run(second, "UPDATE taken SET n = n + 1 WHERE id = 1");
    let fields = refused(first, "UPDATE taken SET n = n + 1 WHERE id = 1");
    provoked.push(("40001", fields, None, again(failure::Connection::Same)));
    run(first, "ROLLBACK");
    run(
        first,
        "SET deadlock_timeout = '10ms'; BEGIN; UPDATE taken SET n = 5 WHERE id = 1",
    );
    run(
        second,
        "SET deadlock_timeout = '10ms'; BEGIN; UPDATE taken SET n = 5 WHERE id = 2",
    );
    first.send(&frontend::write_query(
        b"UPDATE taken SET n = 6 WHERE id = 2",
    ));
    let one = second.query("UPDATE taken SET n = 6 WHERE id = 1");
    let other = first.until_ready();
    let fields = errors(&one)
        .into_iter()
        .chain(errors(&other))
        .next()
        .expect("one of the two is the deadlock's victim");
    provoked.push(("40P01", fields, None, again(failure::Connection::Same)));
    run(first, "ROLLBACK");
    run(second, "ROLLBACK");
    provoked
}

/// The sessions ended -- idle in a transaction, past its transaction's
/// bound, or by the server's administrator, `first` -- and the errors the
/// standards make impossible, an alarm each.
fn ended(server: &Postgres, first: &mut Connection) -> Vec<Provoked> {
    let mut provoked = Vec::new();
    for (setting, code) in [
        ("idle_in_transaction_session_timeout", "25P03"),
        ("transaction_timeout", "25P04"),
    ] {
        let (mut ended, _) = server.connect(SUPERUSER, "postgres");
        run(&mut ended, &format!("SET {setting} = '10ms'; BEGIN"));
        let fields = last_words(&mut ended);
        provoked.push((
            code,
            fields,
            None,
            answer(Problem::Internal, Record::Defect),
        ));
    }
    let (mut ended, _) = server.connect(SUPERUSER, "postgres");
    let pid = value(&mut ended, "SELECT pg_backend_pid()");
    run(first, &format!("SELECT pg_terminate_backend({pid})"));
    let fields = last_words(&mut ended);
    provoked.push(("57P01", fields, None, again(failure::Connection::New)));
    // A message of no type the protocol has: the connection's class, 08.
    let (mut broken, _) = server.connect(SUPERUSER, "postgres");
    broken.send(&[b'?', 0, 0, 0, 4]);
    let fields = last_words(&mut broken);
    provoked.push(("08P01", fields, None, again(failure::Connection::New)));

    let (mut limited, _) = server.connect("limited", "postgres");
    let fields = refused(&mut limited, "INSERT INTO taken VALUES (5, 1)");
    provoked.push((
        "42501",
        fields,
        None,
        answer(Problem::Internal, Record::Alarm),
    ));
    let fields = server
        .try_log_in(&atomos_pgwire::startup::Startup {
            version: atomos_pgwire::startup::Version::V3_0,
            parameters: vec![
                ("user".to_owned(), "limited".to_owned()),
                ("database".to_owned(), "postgres".to_owned()),
            ],
        })
        .expect_err("a second connection of the role is refused");
    provoked.push((
        "53300",
        fields,
        None,
        answer(Problem::Unavailable, Record::Alarm),
    ));
    provoked
}

/// The server shut down, which ends what it provokes: a login while it
/// shuts down smartly, its sessions still served, refused with `57P03`;
/// and every other session of a server one of whose backends was killed --
/// what the postmaster takes for a crash -- told `57P02` as it is ended, a
/// warning before the connection closes.
fn shut(server: &Postgres) -> Vec<Provoked> {
    let mut provoked = Vec::new();
    let (mut victim, _) = server.connect(SUPERUSER, "postgres");
    let (mut killed, _) = server.connect(SUPERUSER, "postgres");
    let (mut superuser, _) = server.connect(SUPERUSER, "postgres");
    // The postmaster's identifier is the first line of its lock file, in
    // the data directory the server reads files of.
    let postmaster = value(
        &mut superuser,
        "SELECT split_part(pg_read_file('postmaster.pid'), E'\\n', 1)",
    );
    run(
        &mut superuser,
        // The program reads the row COPY writes it first: a program that
        // leaves its input unread fails the COPY with a broken pipe.
        &format!("COPY (SELECT 1) TO PROGRAM 'cat >/dev/null; kill -TERM {postmaster}'"),
    );
    // Once the postmaster says it took the request, it takes no login.
    server.hears("received smart shutdown request");
    let fields = server
        .try_log_in(&atomos_pgwire::startup::Startup {
            version: atomos_pgwire::startup::Version::V3_0,
            parameters: vec![
                ("user".to_owned(), SUPERUSER.to_owned()),
                ("database".to_owned(), "postgres".to_owned()),
            ],
        })
        .expect_err("no login while the server shuts down");
    provoked.push(("57P03", fields, None, again(failure::Connection::New)));
    // A backend that kills itself: its answer never comes, and every
    // other session is ended as after a crash.
    killed.send(&frontend::write_query(
        b"COPY (SELECT 1) TO PROGRAM 'cat >/dev/null; kill -9 $PPID'",
    ));
    let said = to_the_end(&mut victim);
    let Some(fields) = notices(&said)
        .into_iter()
        .chain(errors(&said))
        .find(|fields| fields.get(&b'C').is_some_and(|code| code == "57P02"))
    else {
        panic!("no 57P02 among {said:?}");
    };
    provoked.push(("57P02", fields, None, again(failure::Connection::New)));
    provoked
}

/// Verifies: REQ-DATABASE-188. Technique: exhaustive over the names the
/// crate refuses as PostgreSQL's own, and one it takes. Oracle: PostgreSQL
/// 17 itself, which refuses each as a schema's name unquoted.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn every_name_refused_as_postgresql_s_own_is_one_it_refuses_unquoted() {
    let server = Postgres::start();
    let (mut superuser, _) = server.connect(SUPERUSER, "postgres");
    for word in atomos_db::name::RESERVED.into_iter().chain(["pg_x"]) {
        let code = refused(&mut superuser, &format!("CREATE SCHEMA {word}"))[&b'C'].clone();
        // public is a schema every database has; pg_ a prefix kept.
        let expected = match word {
            "public" => "42P06",
            "pg_x" => "42939",
            _ => "42601",
        };
        assert_eq!(code, expected, "{word}");
        assert!(Application::new(word).is_err(), "{word}");
    }
    run(&mut superuser, "CREATE SCHEMA users");
    assert!(Application::new("users").is_ok());
    server.stop();
}

/// Verifies: REQ-DATABASE-195. Technique: decision table, each row of the
/// Access Standard's table that a server provokes, provoked. Oracle:
/// PostgreSQL 17 itself, the SQLSTATE it answers each with, and DAS-800's
/// table the answer of each (DAS-802), 57P03 and 57P02 last, as the
/// server shuts down. 08007 is the pooler's alone and 23001 PostgreSQL
/// 18's: their decisions are the unit tests' (`failure`).
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn every_sqlstate_of_the_table_is_provoked_and_answered_as_the_table_says() {
    let server = Postgres::start();
    let (mut first, _) = server.connect(SUPERUSER, "postgres");
    let (mut second, _) = server.connect(SUPERUSER, "postgres");
    run(
        &mut first,
        "CREATE TABLE taken (id bigint PRIMARY KEY, n integer NOT NULL CHECK (n > 0)); \
         INSERT INTO taken VALUES (1, 1), (2, 1); \
         CREATE TABLE booked (span int4range, EXCLUDE USING gist (span WITH &&)); \
         INSERT INTO booked VALUES ('[1,5)'); \
         CREATE TABLE parent (id bigint PRIMARY KEY); INSERT INTO parent VALUES (1), (2); \
         CREATE TABLE child (parent_id bigint REFERENCES parent); INSERT INTO child VALUES (1); \
         CREATE TABLE kept (parent_id bigint REFERENCES parent ON DELETE RESTRICT); \
         INSERT INTO kept VALUES (2); \
         CREATE ROLE limited LOGIN CONNECTION LIMIT 1",
    );
    let mut provoked = violated(&mut first);
    provoked.extend(contended(&mut first, &mut second));
    provoked.extend(ended(&server, &mut first));
    provoked.extend(shut(&server));
    for (code, fields, side, expected) in &provoked {
        assert_eq!(&fields[&b'C'], code, "{fields:?}");
        assert_eq!(decided(fields, *side), *expected, "{code}");
    }
    server.stop();
}

/// Verifies: REQ-DATABASE-190. Technique: partition over each statement
/// the set lets run outside a transaction, and one it does not. Oracle:
/// PostgreSQL 17 itself, which refuses each in a transaction block
/// (`25001`) and runs it outside one.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_statement_the_set_runs_outside_a_transaction_is_one_the_server_refuses_inside() {
    let server = Postgres::start();
    let (mut superuser, _) = server.connect(SUPERUSER, "postgres");
    run(
        &mut superuser,
        "CREATE TABLE t (c integer); CREATE INDEX a ON t (c); \
         CREATE TABLE p (c integer) PARTITION BY RANGE (c); \
         CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (0) TO (10)",
    );
    for sql in [
        "CREATE INDEX CONCURRENTLY b ON t (c)",
        "REINDEX INDEX CONCURRENTLY a",
        "DROP INDEX CONCURRENTLY b",
        "ALTER TABLE p DETACH PARTITION p1 CONCURRENTLY",
    ] {
        let name = "2026-12-28-000000_expand_index";
        let inside = Migrations::new(&[Embedded {
            name,
            up: sql,
            down: "SELECT 1",
            metadata: None,
        }]);
        assert!(
            matches!(inside, Err(Refusal::RefusedInTransaction { .. })),
            "{sql}: {inside:?}"
        );
        let fields = refused(&mut superuser, &format!("BEGIN; {sql}"));
        assert_eq!(fields[&b'C'], "25001", "{sql}");
        run(&mut superuser, "ROLLBACK");
        run(&mut superuser, sql);
    }
    // An ordinary statement runs in one.
    run(
        &mut superuser,
        "BEGIN; ALTER TABLE t ADD d integer; ROLLBACK",
    );
    server.stop();
}

/// A document of the oracle's: every kind of JSON value its column holds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// A string.
    name: String,
    /// A list.
    tags: Vec<String>,
    /// An integer.
    count: i64,
    /// A number with a fraction.
    ratio: f64,
    /// A number of single precision.
    share: f32,
    /// A truth value, or none.
    enabled: Option<bool>,
}

impl Documented for Settings {
    const TABLE: &'static str = "settings";
    const COLUMN: &'static str = "document";
    const BOUND: usize = LARGEST;
}

/// Verifies: REQ-DATABASE-197, REQ-DATABASE-198. Technique: property:
/// every value of the type written into a real `jsonb` column in its
/// binary form and read back from it, measured as the server prints it.
/// Oracle: PostgreSQL 17 itself -- `jsonb_recv`, `jsonb_send`, and
/// `octet_length(document::text)`, the length a column's `CHECK` bounds
/// (DDS-324; DAS-701).
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn every_document_round_trips_through_a_jsonb_column_measured_as_the_server_prints_it() {
    let server = Postgres::start();
    // The runner takes a closure it may call again: the connection is
    // borrowed for each case.
    let connection = RefCell::new(server.connect(SUPERUSER, "postgres").0);
    // One server for every case: the runner, not the macro, which would
    // start one a case.
    let mut runner = TestRunner::new(atomos_testkit::properties::configuration());
    let strategy = (
        "[^\u{0}]{0,12}",
        proptest::collection::vec("[ -~]{0,4}", 0..3),
        any::<i64>(),
        any::<f64>().prop_filter("a number JSON writes", |ratio| ratio.is_finite()),
        any::<f32>().prop_filter("a number JSON writes", |share| share.is_finite()),
        any::<Option<bool>>(),
    );
    runner
        .run(&strategy, |(name, tags, count, ratio, share, enabled)| {
            let settings = Settings {
                name,
                tags,
                count,
                ratio,
                share,
                enabled,
            };
            let document = Document::new(settings.clone()).expect("within its bound");
            let jsonb = document.write();
            let said = connection.borrow_mut().query_values(
                "SELECT $1::jsonb, octet_length($1::jsonb::text)::text",
                &[Some(&jsonb)],
                Format::Binary,
            );
            prop_assert_eq!(errors(&said), Vec::new());
            let row = rows(&said).remove(0);
            let stored = row[0].clone().expect("a document");
            let back = Document::<Settings>::read(&stored).expect("read back");
            prop_assert_eq!(back.value(), &settings);
            let length = row[1].clone().expect("a length");
            let text = std::str::from_utf8(&jsonb[1..]).expect("UTF-8");
            prop_assert_eq!(
                printed_length(text).map(|length| length.to_string().into_bytes()),
                Some(length)
            );
            Ok(())
        })
        .expect("every document round-trips");
    server.stop();
}

/// The SQLSTATE `sql` is refused with.
fn refusal_of(connection: &mut Connection, sql: &str) -> String {
    refused(connection, sql)[&b'C'].clone()
}

/// The privileges `role` holds on `table`.
fn held(connection: &mut Connection, role: &str, table: &str) -> BTreeSet<String> {
    let said = run(
        connection,
        &format!(
            "SELECT privilege_type FROM information_schema.role_table_grants \
             WHERE grantee = '{role}' AND table_schema || '.' || table_name = '{table}'"
        ),
    );
    rows(&said)
        .into_iter()
        .filter_map(|row| row.into_iter().next().flatten())
        .map(|privilege| String::from_utf8(privilege).expect("text"))
        .collect()
}

/// Verifies: REQ-DATABASE-199. Class S: the replica's append-only
/// privilege is the security property (DDS-101). Technique: state
/// transition: the template migrated, an entry written and refused every
/// change; and the breaker, a grant widened, which the claim on the
/// privileges sees. Oracle:
/// PostgreSQL 17 itself, `42501` for a change of an entry (DDS-101) -- the
/// trigger's to the owner, and to the runtime its missing privilege's or
/// the trigger's alike, so that the runtime's privileges are proven by
/// `information_schema` alone, which the breaker holds to.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn the_ledger_s_replica_takes_entries_and_refuses_every_change_of_one() {
    let server = Postgres::start();
    let (mut superuser, _) = server.connect(SUPERUSER, "postgres");
    if version(&mut superuser) < 180_000 {
        // uuidv7() is PostgreSQL 18's: a stand-in of the same type below
        // it, in the template, as the pinned server is 17 (roadmap M0.70).
        let (mut template, _) = server.connect(SUPERUSER, "template1");
        run(
            &mut template,
            "CREATE FUNCTION public.uuidv7() RETURNS uuid LANGUAGE sql \
             AS 'SELECT pg_catalog.gen_random_uuid()'",
        );
    }
    let identity = database(&server, "identity", Kind::Service);
    let words = |words: &[&str]| -> Vec<Word> {
        words
            .iter()
            .map(|word| Word::new(word).expect("a word"))
            .collect()
    };
    let ledger = Ledger::new(
        identity.application.clone(),
        words(&["person"]),
        words(&["created", "deleted"]),
    )
    .expect("a ledger");
    let (mut owner, _) = server.connect("identity_migrator", "identity");
    run(&mut owner, &ledger.up());
    run(
        &mut owner,
        "CREATE TABLE identity.ledger_entries_2026_12 PARTITION OF identity.ledger_entries \
         FOR VALUES FROM ('2026-12-01') TO ('2027-01-01'); \
         CREATE TRIGGER ledger_entries_refuse_truncate BEFORE TRUNCATE \
         ON identity.ledger_entries_2026_12 \
         FOR EACH STATEMENT EXECUTE FUNCTION identity.ledger_entries_refuse_change()",
    );
    let (mut runtime, _) = server.connect("identity_runtime", "identity");
    let row = "'\\x00000000000000000000000000000000'";
    run(
        &mut runtime,
        &format!(
            "INSERT INTO ledger_pending (subject_uuid, actor_uuid, kind, action, trace, sealed) \
             VALUES (gen_random_uuid(), gen_random_uuid(), 'person', 'created', {row}, ''); \
             DELETE FROM ledger_pending; \
             INSERT INTO ledger_entries (created, ledger_position, subject_uuid, actor_uuid, \
             kind, action, trace, chain, sealed) VALUES ('2026-12-28', 1, gen_random_uuid(), \
             gen_random_uuid(), 'person', 'created', {row}, \
             '\\x{chain}', '')",
            chain = "00".repeat(32),
        ),
    );
    assert_eq!(
        value(&mut runtime, "SELECT count(*) FROM ledger_entries"),
        "1"
    );
    for sql in [
        "UPDATE ledger_entries SET action = 'deleted'",
        "DELETE FROM ledger_entries",
        "TRUNCATE ledger_entries",
    ] {
        assert_eq!(refusal_of(&mut runtime, sql), "42501", "the runtime: {sql}");
    }
    for sql in [
        "UPDATE identity.ledger_entries SET action = 'deleted'",
        "DELETE FROM identity.ledger_entries",
        "TRUNCATE identity.ledger_entries_2026_12",
    ] {
        assert_eq!(refusal_of(&mut owner, sql), "42501", "the owner: {sql}");
    }
    let appended: BTreeSet<String> = ["INSERT", "SELECT"].map(str::to_owned).into();
    assert_eq!(
        held(&mut owner, "identity_runtime", "identity.ledger_entries"),
        appended
    );

    // The breaker: a grant widened is a claim that fails.
    run(
        &mut owner,
        "GRANT UPDATE ON identity.ledger_entries TO identity_runtime",
    );
    assert_ne!(
        held(&mut owner, "identity_runtime", "identity.ledger_entries"),
        appended
    );
    server.stop();
}
