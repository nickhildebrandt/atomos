// SPDX-License-Identifier: Apache-2.0

//! `atomos-db`'s connection, Diesel's over atomos's own binding of libpq,
//! held to PostgreSQL 17 itself, as Debian packages it, pinned and laid over
//! the machine's (decision 0077; decision 0422 section 7): values of each
//! kind through statements Diesel prepares and caches, a transaction and
//! its savepoint committed and rolled back, a violation answered as
//! Diesel's kind, a notice said in the journal, and a connection the server
//! ends. The same behaviours are held without a server, to a stand-in's
//! bytes, by the connection's unit tests.
//!
//! Beside them, Diesel 2.4.1's own tests of its connection to PostgreSQL
//! and of its statement cache and transaction manager there, each rewritten
//! for this connection, and named where it is: what Diesel's `PgConnection`
//! holds, this connection holds (the crate's `ATTRIBUTION.md`, "Upstream
//! tests", lists each and those not taken).

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Instant;

use atomos_db::connection::Connection;
use atomos_journal::message::database::DATABASE_NOTICE;
use atomos_journal::{Recorded, Sending};
use atomos_testkit::postgres::{Postgres, SUPERUSER};
use atomos_testkit::timeout::Timeout;
use diesel::connection::{
    AnsiTransactionManager, CacheSize, Instrumentation, InstrumentationEvent,
    SimpleConnection as _, TransactionManager,
};
// Diesel's trait, by which a transaction is run, where the connection's
// own type holds its name.
use diesel::Connection as _;
use diesel::pg::Pg;
use diesel::prelude::*;
use diesel::result::{DatabaseErrorKind, Error};
use diesel::sql_types::{Integer, Nullable, Text, VarChar};

/// A row of the test's table, read by its columns' names.
#[derive(Debug, PartialEq, Eq, QueryableByName)]
struct Item {
    /// Its number.
    #[diesel(sql_type = Integer)]
    id: i32,
    /// Its name, where it has one.
    #[diesel(sql_type = Nullable<Text>)]
    name: Option<String>,
}

/// A connection to `server`'s `postgres` database as its superuser, its
/// notices sent to `journal`.
fn opened(server: &Postgres, journal: mpsc::Sender<Recorded>) -> Connection {
    let host = server
        .socket_directory()
        .to_str()
        .expect("a UTF-8 directory");
    Connection::open(
        &[("host", host), ("user", SUPERUSER), ("dbname", "postgres")],
        Instant::now() + Timeout::Answer.duration(),
        Timeout::Answer.duration(),
        Sending(journal),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The items of the test's table, in their order.
fn items(connection: &mut Connection) -> Vec<Item> {
    diesel::sql_query("SELECT id, name FROM items ORDER BY id")
        .load(connection)
        .expect("read")
}

/// Verifies: REQ-DATABASE-206, REQ-DATABASE-207, REQ-DATABASE-208.
/// Technique: state transition -- values bound and read back, a
/// transaction committed with a savepoint rolled back inside it, one
/// rolled back whole, a unique violation. Oracle: PostgreSQL itself --
/// what it stores is what was bound, what a rolled back transaction or
/// savepoint wrote is gone, and its SQLSTATE 23505 is Diesel's
/// `UniqueViolation` with the server's constraint.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn values_and_transactions_cross_diesel_s_connection_as_postgresql_keeps_them() {
    let server = Postgres::start();
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    connection
        .batch_execute("CREATE TABLE items (id int4 PRIMARY KEY, name text)")
        .expect("made");
    let insert = |id: i32, name: Option<&str>| {
        diesel::sql_query("INSERT INTO items VALUES ($1, $2)")
            .bind::<Integer, _>(id)
            .bind::<Nullable<Text>, _>(name.map(str::to_owned))
    };
    assert_eq!(insert(1, Some("one")).execute(&mut connection), Ok(1));
    connection
        .transaction(|connection| {
            insert(2, None).execute(connection)?;
            let inner: Result<(), Error> = connection.transaction(|connection| {
                insert(3, Some("three")).execute(connection)?;
                Err(Error::RollbackTransaction)
            });
            assert_eq!(inner, Err(Error::RollbackTransaction));
            Ok::<_, Error>(())
        })
        .expect("committed");
    let rolled_back: Result<(), Error> = connection.transaction(|connection| {
        insert(4, Some("four")).execute(connection)?;
        insert(1, Some("again")).execute(connection).map(drop)
    });
    let Err(Error::DatabaseError(kind, said)) = rolled_back else {
        panic!("the second 1 is refused");
    };
    assert_eq!(
        (kind, said.constraint_name(), said.table_name()),
        (
            DatabaseErrorKind::UniqueViolation,
            Some("items_pkey"),
            Some("items")
        )
    );
    assert_eq!(
        items(&mut connection),
        [
            Item {
                id: 1,
                name: Some("one".to_owned())
            },
            Item { id: 2, name: None }
        ]
    );
    let doubled =
        diesel::select(21_i32.into_sql::<Integer>() * 2).get_result::<i32>(&mut connection);
    assert_eq!(doubled, Ok(42));
    assert_eq!(
        diesel::select(21_i32.into_sql::<Integer>() * 2).get_result::<i32>(&mut connection),
        Ok(42)
    );
    let zone = diesel::sql_query("SELECT current_setting('TimeZone') AS name, 0 AS id")
        .get_result::<Item>(&mut connection);
    assert_eq!(zone.map(|item| item.name), Ok(Some("UTC".to_owned())));
    drop(connection);
    server.stop();
}

/// Verifies: REQ-DATABASE-207, REQ-DATABASE-208, REQ-DATABASE-209.
/// Technique: a worked example of a notice, and error guessing -- the
/// server ends the connection. Oracle: PostgreSQL's `RAISE` (PL/pgSQL,
/// section 41.9), said once in the journal as `database-notice` with its
/// severity and SQLSTATE, its text naming its code and never the server's
/// words (D-20261231-0708); and 57P01, after which libpq says the connection
/// is lost: Diesel's errors are of kind closed and its transaction manager
/// is broken.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_notice_is_said_in_the_journal_and_a_connection_the_server_ends_is_closed() {
    let server = Postgres::start();
    let (journal, heard) = mpsc::channel();
    let mut connection = opened(&server, journal);
    connection
        .batch_execute("DO $$ BEGIN RAISE WARNING 'careful' USING ERRCODE = '01000'; END $$")
        .expect("answered");
    let said: Vec<Recorded> = heard.try_iter().collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].message, said[0].text.as_str()),
        (Some(&DATABASE_NOTICE), "notice of SQLSTATE 01000")
    );
    assert!(
        said[0]
            .fields
            .iter()
            .all(|(_, value)| !value.contains("careful")),
        "{said:?}"
    );
    assert!(
        said[0]
            .fields
            .contains(&("ATOMOS_DATABASE_SQLSTATE".to_owned(), "01000".to_owned())),
        "{said:?}"
    );
    let ended = connection.batch_execute("SELECT pg_terminate_backend(pg_backend_pid())");
    assert!(
        matches!(
            ended,
            Err(Error::DatabaseError(DatabaseErrorKind::ClosedConnection, _))
        ),
        "{ended:?}"
    );
    // Diesel's `PartialEq` holds two `BrokenTransactionManager`s unequal:
    // matched by the variant.
    assert!(matches!(
        connection.transaction(|_| Ok::<_, Error>(())),
        Err(Error::BrokenTransactionManager)
    ));
    drop(connection);
    server.stop();
}

diesel::table! {
    /// Diesel's table of its statement cache's tests.
    users {
        /// A user's number.
        id -> Integer,
        /// Its name.
        name -> Text,
    }
}

define_sql_function! {
    /// SQL's `lower()`, as Diesel's statement cache's tests declare it.
    fn lower(x: VarChar) -> VarChar;
}

/// What counts the statements Diesel's cache takes in: its `CacheQuery`
/// events, as Diesel's `RecordCacheEvents` counts them.
#[derive(Debug, Clone, Default)]
struct CacheCount(Arc<AtomicUsize>);

impl Instrumentation for CacheCount {
    fn on_connection_event(&mut self, event: InstrumentationEvent<'_>) {
        if let InstrumentationEvent::CacheQuery { .. } = event {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl CacheCount {
    /// How many statements the cache took in so far.
    fn taken(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// A connection to `server` whose cache's statements are counted.
fn counting(server: &Postgres) -> (Connection, CacheCount) {
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(server, journal);
    let count = CacheCount::default();
    connection.set_instrumentation(count.clone());
    (connection, count)
}

/// A connection to `server` counted as [`counting`] counts, inside a
/// test's transaction that holds a temporary table `users`, as Diesel's
/// tests of inserts make it.
fn with_users(server: &Postgres) -> (Connection, CacheCount) {
    let (mut connection, count) = counting(server);
    connection
        .begin_test_transaction()
        .expect("a test's transaction");
    connection
        .batch_execute("CREATE TEMPORARY TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        .expect("made");
    (connection, count)
}

/// How deep Diesel's transaction manager counts `connection`'s
/// transactions.
fn depth(connection: &mut Connection) -> Option<NonZeroU32> {
    <AnsiTransactionManager as TransactionManager<Connection>>::transaction_manager_status_mut(
        connection,
    )
    .transaction_depth()
    .expect("a manager that is not broken")
}

/// Whether `connection` stands idle on the server: a command after a
/// transaction that ended runs, where one inside a failed transaction is
/// refused (Diesel's tests ask libpq's status, which this connection keeps
/// to itself).
fn serves(connection: &mut Connection) -> bool {
    connection.batch_execute("SELECT 1").is_ok()
}

/// Verifies: REQ-DATABASE-206. Technique: equivalence partitioning -- one
/// query twice, two of one SQL and other types, two boxed of one SQL and
/// other bind types, two of one type and bind and other SQL, a query of a
/// literal, inserts from a select, plain and boxed, a single insert, a
/// batch of a vector and one of an array, a vector in `IN`, and the cache
/// disabled. Oracle: Diesel
/// 2.4.1's tests of its statement cache with PostgreSQL
/// (`src/connection/statement_cache/strategy.rs`, `tests_pg`): this
/// connection's cache takes in what `PgConnection`'s does, counted by the
/// same events.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn statements_are_cached_as_diesel_s_own_connection_caches_them() {
    let server = Postgres::start();
    // `prepared_statements_are_cached`
    let (mut connection, count) = counting(&server);
    let query = diesel::select(1_i32.into_sql::<Integer>());
    assert_eq!(query.get_result::<i32>(&mut connection), Ok(1));
    assert_eq!(count.taken(), 1);
    assert_eq!(query.get_result::<i32>(&mut connection), Ok(1));
    assert_eq!(count.taken(), 1);
    // `queries_with_identical_sql_but_different_types_are_cached_separately`
    let (mut connection, count) = counting(&server);
    let query = diesel::select(1_i32.into_sql::<Integer>());
    let other = diesel::select("hi".into_sql::<VarChar>());
    assert_eq!(query.get_result::<i32>(&mut connection), Ok(1));
    assert_eq!(count.taken(), 1);
    assert_eq!(
        other.get_result::<String>(&mut connection),
        Ok("hi".to_owned())
    );
    assert_eq!(count.taken(), 2);
    // `queries_with_identical_types_and_sql_but_different_bind_types_are_cached_separately`
    let (mut connection, count) = counting(&server);
    let query = diesel::select(1_i32.into_sql::<Integer>()).into_boxed::<Pg>();
    let other = diesel::select("hi".into_sql::<VarChar>()).into_boxed::<Pg>();
    assert_eq!(query.get_result::<i32>(&mut connection), Ok(1));
    assert_eq!(count.taken(), 1);
    assert_eq!(
        other.get_result::<String>(&mut connection),
        Ok("hi".to_owned())
    );
    assert_eq!(count.taken(), 2);
    // `queries_with_identical_types_and_binds_but_different_sql_are_cached_separately`
    let (mut connection, count) = counting(&server);
    let hi = "HI".into_sql::<VarChar>();
    let query = diesel::select(hi).into_boxed::<Pg>();
    let other = diesel::select(lower(hi)).into_boxed::<Pg>();
    assert_eq!(
        query.get_result::<String>(&mut connection),
        Ok("HI".to_owned())
    );
    assert_eq!(count.taken(), 1);
    assert_eq!(
        other.get_result::<String>(&mut connection),
        Ok("hi".to_owned())
    );
    assert_eq!(count.taken(), 2);
    // `queries_with_sql_literal_nodes_are_not_cached`
    let (mut connection, count) = counting(&server);
    let literal = diesel::select(diesel::dsl::sql::<Integer>("1"));
    assert_eq!(literal.get_result::<i32>(&mut connection), Ok(1));
    assert_eq!(count.taken(), 0);
    // `inserts_from_select_are_cached`
    let (mut connection, count) = with_users(&server);
    let insert = users::table
        .filter(users::id.eq(42))
        .insert_into(users::table)
        .into_columns((users::id, users::name));
    assert!(insert.execute(&mut connection).is_ok());
    assert_eq!(count.taken(), 1);
    let insert = users::table
        .filter(users::id.eq(42))
        .into_boxed()
        .insert_into(users::table)
        .into_columns((users::id, users::name));
    assert!(insert.execute(&mut connection).is_ok());
    assert_eq!(count.taken(), 2);
    // `single_inserts_are_cached`
    let (mut connection, count) = with_users(&server);
    let single =
        diesel::insert_into(users::table).values((users::id.eq(42), users::name.eq("Foo")));
    assert_eq!(single.execute(&mut connection), Ok(1));
    assert_eq!(count.taken(), 1);
    // `dynamic_batch_inserts_are_not_cached`
    let (mut connection, count) = with_users(&server);
    let batch =
        diesel::insert_into(users::table).values(vec![(users::id.eq(42), users::name.eq("Foo"))]);
    assert_eq!(batch.execute(&mut connection), Ok(1));
    assert_eq!(count.taken(), 0);
    // `static_batch_inserts_are_cached`
    let (mut connection, count) = with_users(&server);
    let batch =
        diesel::insert_into(users::table).values([(users::id.eq(42), users::name.eq("Foo"))]);
    assert_eq!(batch.execute(&mut connection), Ok(1));
    assert_eq!(count.taken(), 1);
    // `queries_containing_in_with_vec_are_cached`
    let (mut connection, count) = counting(&server);
    let within = diesel::select(1_i32.into_sql::<Integer>().eq_any(vec![1, 2, 3]));
    assert_eq!(within.get_result::<bool>(&mut connection), Ok(true));
    assert_eq!(count.taken(), 1);
    // `disabling_the_cache_works`
    let (mut connection, count) = counting(&server);
    connection.set_prepared_statement_cache_size(CacheSize::Disabled);
    let query = diesel::select(1_i32.into_sql::<Integer>());
    assert_eq!(query.get_result::<i32>(&mut connection), Ok(1));
    assert_eq!(count.taken(), 0);
    assert_eq!(query.get_result::<i32>(&mut connection), Ok(1));
    assert_eq!(count.taken(), 0);
    drop(connection);
    server.stop();
}

/// Verifies: REQ-DATABASE-207, REQ-DATABASE-208. Technique: error guessing
/// -- a query of a relation that does not exist, a `COMMIT` and a
/// `ROLLBACK` asked outside a transaction. Oracle: Diesel 2.4.1's tests of
/// its connection to PostgreSQL (`src/pg/connection/mod.rs`,
/// `malformed_sql_query`,
/// `transaction_manager_returns_an_error_when_attempting_to_commit_outside_of_a_transaction`
/// and `..._to_rollback_outside_of_a_transaction`): the server's position of
/// the error is Diesel's, and the manager refuses both, counting no
/// transaction.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_malformed_query_says_where_and_no_transaction_ends_outside_one() {
    let server = Postgres::start();
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    let malformed =
        diesel::sql_query("SELECT not_existent FROM also_not_there;").execute(&mut connection);
    let Err(Error::DatabaseError(_, said)) = malformed else {
        panic!("a query of no relation is refused: {malformed:?}");
    };
    assert_eq!(said.statement_position(), Some(26));
    assert_eq!(depth(&mut connection), None);
    assert!(matches!(
        AnsiTransactionManager::commit_transaction(&mut connection),
        Err(Error::NotInTransaction)
    ));
    assert!(matches!(
        AnsiTransactionManager::rollback_transaction(&mut connection),
        Err(Error::NotInTransaction)
    ));
    assert_eq!(depth(&mut connection), None);
    drop(connection);
    server.stop();
}

/// Verifies: REQ-DATABASE-208. Technique: state transition -- a syntax
/// error inside a transaction, and inside a savepoint of one that goes
/// on. Oracle: Diesel 2.4.1's tests of its connection to PostgreSQL
/// (`src/pg/connection/mod.rs`,
/// `postgres_transaction_is_rolled_back_upon_syntax_error` and
/// `nested_postgres_transaction_is_rolled_back_upon_syntax_error`): the
/// error fails the server's transaction, which the manager rolls back
/// whole, or to the savepoint, after which the outer transaction runs on
/// and commits, the connection idle and the manager counting none.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_syntax_error_rolls_back_its_transaction_or_its_savepoint() {
    let server = Postgres::start();
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    assert_eq!(depth(&mut connection), None);
    let failed: Result<usize, Error> = connection.transaction(|connection| {
        assert_eq!(depth(connection), NonZeroU32::new(1));
        let query = diesel::sql_query("SELECT_SYNTAX_ERROR 1").execute(connection);
        assert!(query.is_err());
        query
    });
    assert!(failed.is_err());
    assert_eq!(depth(&mut connection), None);
    assert!(serves(&mut connection));
    let outer: Result<usize, Error> = connection.transaction(|connection| {
        assert_eq!(depth(connection), NonZeroU32::new(1));
        let inner: Result<usize, Error> = connection.transaction(|connection| {
            assert_eq!(depth(connection), NonZeroU32::new(2));
            diesel::sql_query("SELECT_SYNTAX_ERROR 1").execute(connection)
        });
        assert!(inner.is_err());
        assert_eq!(depth(connection), NonZeroU32::new(1));
        diesel::sql_query("SELECT 1").execute(connection)
    });
    assert!(outer.is_ok(), "{outer:?}");
    assert_eq!(depth(&mut connection), None);
    assert!(serves(&mut connection));
    drop(connection);
    server.stop();
}

/// Verifies: REQ-DATABASE-207, REQ-DATABASE-208. Technique: state
/// transition -- two serialisable transactions on two connections, each
/// reading what the other writes, interleaved on one thread. Oracle:
/// Diesel 2.4.1's test of its connection to PostgreSQL
/// (`src/pg/connection/mod.rs`,
/// `postgres_transaction_depth_is_tracked_properly_on_serialization_failure`):
/// one commits, the other is refused as Diesel's `SerializationFailure`
/// (SQLSTATE 40001), and both connections stand idle, their managers
/// counting no transaction.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_serialization_failure_ends_its_transaction_in_diesel_s_count() {
    let server = Postgres::start();
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut first = opened(&server, journal.clone());
    let mut second = opened(&server, journal);
    first
        .batch_execute(
            "CREATE TABLE serialization_example (id SERIAL PRIMARY KEY, class INTEGER NOT NULL); \
             INSERT INTO serialization_example (class) VALUES (1), (2)",
        )
        .expect("made");
    let read = |class: i32| {
        diesel::sql_query("SELECT count(*) FROM serialization_example WHERE class = $1")
            .bind::<Integer, _>(class)
    };
    let write = |class: i32| {
        diesel::sql_query("INSERT INTO serialization_example (class) VALUES ($1)")
            .bind::<Integer, _>(class)
    };
    let serialisable = "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE";
    let mut inner = None;
    let outer: Result<usize, Error> = first.transaction(|first| {
        first.batch_execute(serialisable)?;
        assert_eq!(depth(first), NonZeroU32::new(1));
        read(1).execute(first)?;
        inner = Some(second.transaction::<usize, Error, _>(|second| {
            second.batch_execute(serialisable)?;
            assert_eq!(depth(second), NonZeroU32::new(1));
            read(2).execute(second)?;
            write(2).execute(first)?;
            write(1).execute(second)
        }));
        Ok(0)
    });
    let inner = inner.expect("the second transaction ran");
    // The one that committed first, and the one refused after it.
    let (committed, refused) = if inner.is_ok() {
        (inner, outer)
    } else {
        (outer, inner)
    };
    assert!(committed.is_ok(), "{committed:?} {refused:?}");
    assert!(
        matches!(
            &refused,
            Err(Error::DatabaseError(
                DatabaseErrorKind::SerializationFailure,
                _
            ))
        ),
        "{refused:?}"
    );
    for connection in [&mut first, &mut second] {
        assert_eq!(depth(connection), None);
        assert!(serves(connection));
    }
    drop((first, second));
    server.stop();
}

/// Verifies: REQ-DATABASE-207, REQ-DATABASE-208. Technique: error guessing
/// -- a `COMMIT` the server refuses: a deferred unique constraint, and a
/// deferred constraint trigger that raises. Oracle: Diesel 2.4.1's tests
/// of its connection to PostgreSQL (`src/pg/connection/mod.rs`,
/// `postgres_transaction_is_rolled_back_upon_deferred_constraint_failure`
/// and `postgres_transaction_is_rolled_back_upon_deferred_trigger_failure`):
/// the transaction is refused at its end, the server ends it all the same,
/// and the manager counts none, the connection idle.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_commit_the_server_refuses_ends_the_transaction() {
    let server = Postgres::start();
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    let constrained: Result<(), Error> = connection.transaction(|connection| {
        assert_eq!(depth(connection), NonZeroU32::new(1));
        connection.batch_execute(
            "CREATE TABLE deferred_constraint_commit (id INT UNIQUE INITIALLY DEFERRED); \
             INSERT INTO deferred_constraint_commit VALUES (1)",
        )?;
        let again = diesel::sql_query("INSERT INTO deferred_constraint_commit VALUES (1)")
            .execute(connection);
        assert!(again.is_ok(), "{again:?}");
        Ok(())
    });
    assert!(
        matches!(
            constrained,
            Err(Error::DatabaseError(DatabaseErrorKind::UniqueViolation, _))
        ),
        "{constrained:?}"
    );
    assert_eq!(depth(&mut connection), None);
    assert!(serves(&mut connection));
    let triggered: Result<(), Error> = connection.transaction(|connection| {
        assert_eq!(depth(connection), NonZeroU32::new(1));
        connection.batch_execute(
            "CREATE TABLE deferred_trigger_commit (id INT UNIQUE INITIALLY DEFERRED); \
             CREATE FUNCTION transaction_depth_blow_up() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN IF NEW.id = 42 THEN RAISE EXCEPTION 'Transaction kaboom'; END IF; \
             RETURN NEW; END; $$; \
             CREATE CONSTRAINT TRIGGER transaction_depth_trigger \
             AFTER INSERT ON deferred_trigger_commit DEFERRABLE INITIALLY DEFERRED \
             FOR EACH ROW EXECUTE PROCEDURE transaction_depth_blow_up()",
        )?;
        let inserted = diesel::sql_query("INSERT INTO deferred_trigger_commit VALUES (42)")
            .execute(connection);
        assert!(inserted.is_ok(), "{inserted:?}");
        Ok(())
    });
    let Err(Error::DatabaseError(_, said)) = &triggered else {
        panic!("the trigger refuses the commit: {triggered:?}");
    };
    assert_eq!(said.message(), "Transaction kaboom");
    assert_eq!(depth(&mut connection), None);
    assert!(serves(&mut connection));
    drop(connection);
    server.stop();
}

/// Verifies: REQ-DATABASE-208. Technique: error guessing -- a write in a
/// savepoint of a transaction set read-only there. Oracle: Diesel 2.4.1's
/// test of its transaction manager with PostgreSQL
/// (`src/connection/transaction_manager.rs`,
/// `some_libpq_failures_are_recoverable_by_rolling_back_the_savepoint_only`,
/// which "crates.io depends on"): the write is refused, the savepoint
/// rolled back -- and with it the read-only setting --, and the
/// transaction runs on and commits.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_failure_inside_a_savepoint_is_mended_by_its_rollback_alone() {
    let server = Postgres::start();
    let (journal, _) = mpsc::channel::<Recorded>();
    let mut connection = opened(&server, journal);
    assert_eq!(depth(&mut connection), None);
    let ran: Result<(), Error> = connection.transaction(|connection| {
        connection.batch_execute(
            "CREATE TABLE IF NOT EXISTS rollback_test (id INT PRIMARY KEY, value INT NOT NULL)",
        )?;
        let refused: Result<usize, Error> = connection.transaction(|connection| {
            connection.batch_execute("SET TRANSACTION READ ONLY")?;
            diesel::sql_query("UPDATE rollback_test SET value = 0").execute(connection)
        });
        assert!(
            matches!(
                refused,
                Err(Error::DatabaseError(
                    DatabaseErrorKind::ReadOnlyTransaction,
                    _
                ))
            ),
            "{refused:?}"
        );
        diesel::sql_query("SELECT 1").execute(connection).map(drop)
    });
    assert!(ran.is_ok(), "{ran:?}");
    assert_eq!(depth(&mut connection), None);
    drop(connection);
    server.stop();
}
