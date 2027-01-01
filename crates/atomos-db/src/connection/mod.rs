// SPDX-License-Identifier: Apache-2.0

//! A service's connection to its PostgreSQL database, as Diesel drives it:
//! Diesel's query builder and PostgreSQL backend over libpq, reached
//! through atomos's own binding (`atomos-libpq`; D-20261223-0140, "Diesel
//! on Debian's libpq, no client of our own"; D-20261227-1953-5, every
//! binding of a C library atomos's own). It implements the interface Diesel
//! opens to a connection written outside it (its feature
//! `i-implement-a-third-party-backend-and-opt-into-breaking-changes`):
//! `Connection`, `LoadConnection`, `SimpleConnection` and the cache of the
//! types a query names, over which Diesel's transactions and its lookups
//! of a type's OID run.
//!
//! - **Its start** waits under a deadline: [`Connection::open`] takes one,
//!   and Diesel's `establish` takes it from the URL's `connect_timeout`,
//!   which it asks for, as a wait with none would wait for ever (libpq:
//!   "Zero, negative, or not specified means wait indefinitely"). It is
//!   made with UTF-8 as its client encoding and UTC as its time zone,
//!   Diesel's readings of a text and of a time.
//! - **Every command** is bounded: [`Connection::open`] takes the bound
//!   each is given, from its send to its last result, and `establish`
//!   gives each the URL's `connect_timeout` again -- a pool names its own
//!   (47-atomosdb). A command past its bound closes the connection, which
//!   refuses every command after it; Diesel hears a closed connection.
//! - **A query** is run as Diesel's statement cache says: a statement it
//!   caches is prepared once by its name and run by it
//!   (`PQsendPrepare()`, `PQsendQueryPrepared()`), one it does not is sent
//!   with its values at once (`PQsendQueryParams()`); every value crosses
//!   in binary, Diesel's form.
//! - **An error** is Diesel's `DatabaseError`, its kind by its SQLSTATE
//!   (PostgreSQL 17's documentation, appendix A) and closed where libpq
//!   says the connection is lost or the connection is closed, its fields
//!   the server's.
//! - **A transaction's state** is kept as libpq last heard it from the
//!   server (`PQtransactionStatus()`): idle mends Diesel's transaction
//!   manager -- a failed `COMMIT` still ends the transaction -- and an
//!   unknown state, a lost connection, breaks it.
//! - **A notice** of the server, or of libpq, is said in the journal as
//!   the catalogue's `database-notice`, at the priority of its severity,
//!   its SQLSTATE and severity as fields of its own, its text naming its
//!   SQLSTATE; the server's message, a peer's words, is recorded nowhere
//!   (D-20261231-0708). Never printed.
//!
//! What is not taken: a `COPY` in or out, refused as an error of a closed
//! connection, as atomos-libpq closes a connection a `COPY` began on; a
//! result read row by row.
//!
//! Diesel's own: the transaction manager kept to libpq's status
//! (`followed`) and the kinds of the SQLSTATEs Diesel names (`KINDS`)
//! follow Diesel 2.4.1's PostgreSQL connection (`src/pg/connection/mod.rs`,
//! `update_transaction_manager_status()`; `src/pg/connection/result.rs`,
//! `PgResult::new()`), MIT OR Apache-2.0; the crate's `ATTRIBUTION.md`
//! names them.

mod row;

use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::Technical;
use atomos_journal::message::database::DATABASE_NOTICE;
use atomos_journal::{Journal, Priority, Process};
use atomos_libpq::{Answer, Diagnostic, State, Status, Transaction};
use diesel::connection::statement_cache::{
    MaybeCached, PrepareForCache, PreparedStatement, StatementCache,
};
use diesel::connection::{
    AnsiTransactionManager, CacheSize, ConnectionSealed, DefaultLoadingMode, DynInstrumentation,
    Instrumentation, InstrumentationEvent, LoadConnection, SimpleConnection, StrQueryHelper,
    TransactionManager, TransactionManagerStatus,
};
use diesel::expression::QueryMetadata;
use diesel::pg::{GetPgMetadataCache, Pg, PgMetadataCache, PgTypeMetadata};
use diesel::query_builder::bind_collector::RawBytesBindCollector;
use diesel::query_builder::{Query, QueryFragment, QueryId};
use diesel::result::{
    ConnectionError, ConnectionResult, DatabaseErrorInformation, DatabaseErrorKind, Error,
    QueryResult, SqlState,
};

pub use row::{Cursor, Field, Row};

/// The field of a notice's entry that names its severity.
const SEVERITY: FieldName = FieldName::new("ATOMOS_DATABASE_SEVERITY");

/// The field of a notice's entry that names its SQLSTATE.
const SQLSTATE: FieldName = FieldName::new("ATOMOS_DATABASE_SQLSTATE");

/// The text of a notice of PostgreSQL's severity `DEBUG`: a debug line,
/// the journal's own, whose facts are its fields (decision 0352).
pub(crate) const DEBUG_NOTICE: &str = "the database sent a notice at debug";

/// A connection to a PostgreSQL database, Diesel's (`diesel::Connection`).
pub struct Connection {
    /// libpq's connection.
    libpq: atomos_libpq::Connection,
    /// Diesel's transaction manager, kept to libpq's transaction state.
    transaction: AnsiTransactionManager,
    /// The statements prepared on the connection, by Diesel's cache.
    statements: StatementCache<Pg, Statement>,
    /// The OIDs of the types a query named by name.
    types: PgMetadataCache,
    /// What is told of each query and each start.
    instrumentation: DynInstrumentation,
}

impl fmt::Debug for Connection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Connection")
            .field("libpq", &self.libpq)
            .field("transaction", &self.transaction)
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// A connection made with `parameters` -- libpq's keywords and their
    /// values (PostgreSQL 17's documentation, section 32.1.2) -- by
    /// `deadline`, each of its commands bounded by `within`, UTF-8 its
    /// client encoding whatever they say and UTC its time zone, every
    /// notice on it said in `journal`.
    ///
    /// # Errors
    ///
    /// `BadConnection` with libpq's words where it is not made by the
    /// deadline, or `within` is zero or past what the clock counts;
    /// `CouldntSetupConfiguration` where the server refuses its time zone.
    pub fn open(
        parameters: &[(&str, &str)],
        deadline: Instant,
        within: Duration,
        journal: impl Journal + Send + 'static,
    ) -> ConnectionResult<Self> {
        let journal = Mutex::new(journal);
        let parameters: Vec<(&str, &str)> = parameters
            .iter()
            .copied()
            .chain([("client_encoding", "UTF8")])
            .collect();
        let libpq =
            atomos_libpq::Connection::connect(&parameters, deadline, within, move |notice| {
                say(&journal, notice);
            })
            .map_err(|error| ConnectionError::BadConnection(atomos_error::said(&error)))?;
        let mut opened = Self {
            libpq,
            transaction: AnsiTransactionManager::default(),
            statements: StatementCache::new(),
            types: PgMetadataCache::new(),
            instrumentation: DynInstrumentation::none(),
        };
        opened
            .batch_execute("SET TIME ZONE 'UTC'")
            .map_err(ConnectionError::CouldntSetupConfiguration)?;
        Ok(opened)
    }

    /// `source` run with its values: its statement prepared once where
    /// Diesel's cache keeps it, its answer checked, and the transaction
    /// manager kept to the state libpq heard.
    fn run<T>(&mut self, source: &T) -> QueryResult<Answer>
    where
        T: QueryFragment<Pg> + QueryId,
    {
        let query = diesel::debug_query::<Pg, _>(source);
        self.instrumentation
            .on_connection_event(InstrumentationEvent::start_query(&query));
        let answered = self.answer(source);
        self.follow(answered.is_err());
        self.instrumentation
            .on_connection_event(InstrumentationEvent::finish_query(
                &query,
                answered.as_ref().err(),
            ));
        answered
    }

    /// `source`'s answer: its values collected, its statement taken from
    /// the cache or made, run, and its answer checked.
    fn answer<T>(&mut self, source: &T) -> QueryResult<Answer>
    where
        T: QueryFragment<Pg> + QueryId,
    {
        let mut collector = RawBytesBindCollector::<Pg>::new();
        source.collect_binds(&mut collector, self, &Pg)?;
        let RawBytesBindCollector {
            metadata, binds, ..
        } = collector;
        let Self {
            libpq: connection,
            statements,
            instrumentation,
            ..
        } = self;
        let statement: MaybeCached<'_, Statement> = statements.cached_statement(
            source,
            &Pg,
            &metadata,
            &mut *connection,
            Statement::prepare,
            &mut **instrumentation,
        )?;
        let values: Vec<Option<&[u8]>> = binds.iter().map(Option::as_deref).collect();
        // Diesel's cache holds a cached statement's count of parameters to
        // the query's before it lends it.
        let answer = match &*statement {
            Statement::Named { name, .. } => connection.execute_prepared(name, &values),
            Statement::Unnamed { command, types } => {
                connection.execute_with(command, types, &values)
            }
        };
        checked(connection, answer)
    }

    /// Diesel's transaction manager kept to where libpq last heard the
    /// connection stand, after a command that `failed` or not ([`followed`]).
    fn follow(&mut self, failed: bool) {
        let transaction = self.libpq.transaction();
        let status =
            <AnsiTransactionManager as TransactionManager<Self>>::transaction_manager_status_mut(
                self,
            );
        followed(transaction, failed, status);
    }
}

/// Diesel's transaction manager's `status` kept to `transaction`, where
/// libpq last heard the connection stand after a command that `failed` or
/// not: Diesel 2.4.1's `update_transaction_manager_status()` (its
/// `src/pg/connection/mod.rs`, MIT OR Apache-2.0), case for case but the
/// one its arm below says.
fn followed(transaction: Transaction, failed: bool, status: &mut TransactionManagerStatus) {
    match transaction {
        // No transaction stands on the server: a `COMMIT` that failed ended
        // it all the same, and the manager is mended.
        Transaction::Idle => *status = TransactionManagerStatus::default(),
        // The connection is lost: the manager runs nothing more.
        Transaction::Unknown => status.set_in_error(),
        // A transaction stands on the server where the manager counts none,
        // after an error: the two disagree. Diesel breaks the manager so
        // for an open transaction alone; for a failed one it marks a
        // rollback needed, which a manager that counts no transaction
        // cannot do -- it would roll back none and run on inside the
        // server's failed one. Here it is broken too, a departure from
        // Diesel's.
        Transaction::Open | Transaction::Failed
            if failed && matches!(status.transaction_depth(), Ok(None)) =>
        {
            status.set_in_error();
        }
        // The server's transaction failed: the manager rolls it back, to
        // the savepoint or the whole of it, before anything else.
        Transaction::Failed => status.set_requires_rollback_maybe_up_to_top_level(true),
        // A command went well inside a transaction that stands: a rollback
        // to its savepoint has mended it.
        Transaction::Open if !failed => {
            status.set_requires_rollback_maybe_up_to_top_level(false);
        }
        Transaction::Open | Transaction::Active => {}
    }
}

/// The notice `notice` said in `journal`, at the priority of its severity,
/// its text naming it by its SQLSTATE -- or saying it has none, as libpq's
/// own notices have none --, and one of `DEBUG` as a debug line, said only
/// where the journal's detail is debug, its text [`DEBUG_NOTICE`] and its
/// facts its fields (decision 0352); never by the server's message: that is
/// a peer's words, recorded neither as the text nor as a field
/// (D-20261231-0708). The server's fields are a peer's too, held to their
/// form before they name anything (decision 0422 section 6): a code that is
/// no SQLSTATE names none, and a severity that is none of PostgreSQL's is
/// no field.
fn say(journal: &Mutex<impl Journal>, notice: &Diagnostic) {
    let severity = notice
        .severity()
        .filter(|severity| SEVERITIES.contains(severity));
    let code = notice.code().filter(|code| sqlstate(code));
    let fields = || -> Vec<atomos_journal::field::Field> {
        [(SEVERITY, severity), (SQLSTATE, code)]
            .into_iter()
            .filter_map(|(name, value)| {
                Some(atomos_journal::field::Field::new(name, &Technical(value?)))
            })
            .collect()
    };
    let mut journal = journal.lock().unwrap_or_else(PoisonError::into_inner);
    let priority = match severity {
        Some("WARNING") => Priority::Warning,
        Some("INFO" | "LOG") => Priority::Info,
        Some("DEBUG") => {
            atomos_journal::debug_to(&mut *journal, DEBUG_NOTICE, fields);
            return;
        }
        _ => Priority::Notice,
    };
    let text = code.map_or_else(
        || "notice of no SQLSTATE".to_owned(),
        |code| format!("notice of SQLSTATE {code}"),
    );
    journal.record(&Entry::new(priority, &DATABASE_NOTICE, &text).with(&fields()));
}

/// The severities PostgreSQL names a notice or an error by, untranslated
/// (PostgreSQL 17's documentation, section 55.8, `V`).
const SEVERITIES: [&str; 8] = [
    "ERROR", "FATAL", "PANIC", "WARNING", "NOTICE", "DEBUG", "INFO", "LOG",
];

/// Whether `code` has a SQLSTATE's form: five characters, each a digit or
/// an upper-case ASCII letter (PostgreSQL 17's documentation, appendix A).
fn sqlstate(code: &str) -> bool {
    code.len() == 5
        && code
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
}

/// A statement as Diesel's cache keeps it: prepared on the server by its
/// name, or sent with its values each time.
#[derive(Debug)]
enum Statement {
    /// Prepared by `PQsendPrepare()` as `name`, of `count` parameters.
    Named {
        /// Its name on the server.
        name: String,
        /// How many parameters it takes.
        count: usize,
    },
    /// Sent whole with its values by `PQsendQueryParams()`.
    Unnamed {
        /// The statement.
        command: String,
        /// Its parameters' types.
        types: Vec<u32>,
    },
}

impl PreparedStatement for Statement {
    fn parameter_count(&self) -> u64 {
        let count = match self {
            Self::Named { count, .. } => *count,
            Self::Unnamed { types, .. } => types.len(),
        };
        u64::try_from(count).unwrap_or(u64::MAX)
    }
}

impl Statement {
    /// `command` as Diesel's cache asks: prepared on the server under a
    /// name of its counter where it is kept, else held to be sent whole.
    fn prepare(
        connection: &mut atomos_libpq::Connection,
        command: &str,
        cached: PrepareForCache,
        types: &[PgTypeMetadata],
    ) -> QueryResult<Self> {
        let types = types
            .iter()
            .map(PgTypeMetadata::oid)
            .collect::<Result<Vec<u32>, _>>()
            .map_err(|refused| Error::SerializationError(Box::new(refused)))?;
        match cached {
            PrepareForCache::Yes { counter } => {
                let name = format!("atomos_db_{counter}");
                let answer = connection.prepare(&name, command, &types);
                checked(connection, answer)?;
                Ok(Self::Named {
                    name,
                    count: types.len(),
                })
            }
            PrepareForCache::No => Ok(Self::Unnamed {
                command: command.to_owned(),
                types,
            }),
        }
    }
}

/// `answer` as Diesel takes it: a result of a command or of rows, or the
/// error the server or libpq answered.
fn checked(
    connection: &atomos_libpq::Connection,
    answer: Result<Answer, atomos_libpq::Error>,
) -> QueryResult<Answer> {
    let answer = answer.map_err(|refused| diesel_error(connection.state(), refused))?;
    match answer.status() {
        Status::CommandOk | Status::TuplesOk => Ok(answer),
        Status::EmptyQuery => Err(Error::DatabaseError(
            DatabaseErrorKind::Unknown,
            Box::new("the command was empty".to_owned()),
        )),
        // atomos-libpq has closed the connection, which a COPY left in no
        // state to take another command.
        Status::CopyIn | Status::CopyOut | Status::CopyBoth => Err(Error::DatabaseError(
            kind(connection.state(), None),
            Box::new(connection.message()),
        )),
        _ => {
            let diagnostic = answer.diagnostic();
            let kind = kind(connection.state(), diagnostic.code());
            // An error libpq made itself -- a connection lost, a protocol
            // broken -- has no fields of the server's: its words are the
            // connection's.
            let said = diagnostic
                .message()
                .is_none()
                .then(|| connection.message().trim_end().to_owned())
                .filter(|said| !said.is_empty())
                .unwrap_or_else(|| "an error without a message".to_owned());
            Err(Error::DatabaseError(
                kind,
                Box::new(Reported { diagnostic, said }),
            ))
        }
    }
}

/// Diesel's kind of each SQLSTATE it names (PostgreSQL 17's documentation,
/// appendix A): integrity's violations, a serialization's failure, a write
/// in a read-only transaction, and a connection's exceptions -- Diesel
/// 2.4.1's table (`src/pg/connection/result.rs`, `PgResult::new()`, MIT OR
/// Apache-2.0), code for code, sorted by code.
const KINDS: [(&str, DatabaseErrorKind); 12] = [
    ("08000", DatabaseErrorKind::ClosedConnection),
    ("08001", DatabaseErrorKind::ClosedConnection),
    ("08004", DatabaseErrorKind::ClosedConnection),
    ("08006", DatabaseErrorKind::ClosedConnection),
    ("23001", DatabaseErrorKind::RestrictViolation),
    ("23502", DatabaseErrorKind::NotNullViolation),
    ("23503", DatabaseErrorKind::ForeignKeyViolation),
    ("23505", DatabaseErrorKind::UniqueViolation),
    ("23514", DatabaseErrorKind::CheckViolation),
    ("23P01", DatabaseErrorKind::ExclusionViolation),
    ("25006", DatabaseErrorKind::ReadOnlyTransaction),
    ("40001", DatabaseErrorKind::SerializationFailure),
];

/// Diesel's error for libpq's refusal of a command, `refused`, on a
/// connection in `state`: a value libpq cannot take -- a text with a NUL,
/// too many parameters or too long a value -- is Diesel's error of a
/// value; every other refusal is of the connection or the server, Diesel's
/// `DatabaseError` of the connection's kind -- closed where the refusal
/// closed it (a bound passed, a wait on its socket failed) or found it
/// closed.
fn diesel_error(state: State, refused: atomos_libpq::Error) -> Error {
    match refused {
        atomos_libpq::Error::Text(_)
        | atomos_libpq::Error::Parameters { .. }
        | atomos_libpq::Error::Length { .. }
        | atomos_libpq::Error::Types { .. } => Error::SerializationError(Box::new(refused)),
        refused => Error::DatabaseError(kind(state, None), Box::new(atomos_error::said(&refused))),
    }
}

/// Diesel's kind of an error of SQLSTATE `code` on a connection in
/// `state`: closed wherever libpq says the connection is lost or it is
/// closed, else as [`KINDS`] names the code, and unknown where it names
/// none.
fn kind(state: State, code: Option<&str>) -> DatabaseErrorKind {
    if state == State::Failed {
        return DatabaseErrorKind::ClosedConnection;
    }
    KINDS
        .iter()
        .find(|(named, _)| Some(*named) == code)
        .map_or(DatabaseErrorKind::Unknown, |(_, kind)| *kind)
}

/// The server's error, as Diesel asks its fields; `said` its message where
/// the error carries none.
#[derive(Debug)]
struct Reported {
    diagnostic: Diagnostic,
    said: String,
}

impl DatabaseErrorInformation for Reported {
    fn message(&self) -> &str {
        self.diagnostic.message().unwrap_or(&self.said)
    }

    fn details(&self) -> Option<&str> {
        self.diagnostic.detail()
    }

    fn hint(&self) -> Option<&str> {
        self.diagnostic.hint()
    }

    fn table_name(&self) -> Option<&str> {
        self.diagnostic.table()
    }

    fn column_name(&self) -> Option<&str> {
        self.diagnostic.column()
    }

    fn constraint_name(&self) -> Option<&str> {
        self.diagnostic.constraint()
    }

    fn statement_position(&self) -> Option<i32> {
        self.diagnostic
            .position()
            .and_then(|position| i32::try_from(position).ok())
    }

    fn sqlstate(&self) -> Option<SqlState> {
        self.diagnostic.code()?.parse().ok()
    }
}

impl SimpleConnection for Connection {
    /// `query`, one or more statements, sent in the simple protocol
    /// (`PQsendQuery()`).
    fn batch_execute(&mut self, query: &str) -> QueryResult<()> {
        let said = StrQueryHelper::new(query);
        self.instrumentation
            .on_connection_event(InstrumentationEvent::start_query(&said));
        let answer = self.libpq.execute(query);
        let answered = checked(&self.libpq, answer).map(drop);
        self.follow(answered.is_err());
        self.instrumentation
            .on_connection_event(InstrumentationEvent::finish_query(
                &said,
                answered.as_ref().err(),
            ));
        answered
    }
}

impl ConnectionSealed for Connection {}

impl diesel::Connection for Connection {
    type Backend = Pg;
    type TransactionManager = AnsiTransactionManager;

    /// A connection to the database `url` names, a libpq URI or keyword
    /// string (section 32.1.1), made within its `connect_timeout`, which it
    /// must name, and each of its commands bounded by it too, every notice
    /// said in the process's journal.
    fn establish(url: &str) -> ConnectionResult<Self> {
        let mut instrumentation = DynInstrumentation::default_instrumentation();
        instrumentation.on_connection_event(InstrumentationEvent::start_establish_connection(url));
        let established = established(url);
        instrumentation.on_connection_event(InstrumentationEvent::finish_establish_connection(
            url,
            established.as_ref().err(),
        ));
        let mut established = established?;
        established.instrumentation = instrumentation;
        Ok(established)
    }

    fn execute_returning_count<T>(&mut self, source: &T) -> QueryResult<usize>
    where
        T: QueryFragment<Pg> + QueryId,
    {
        let answer = self.run(source)?;
        Ok(answer
            .affected()
            .and_then(|count| usize::try_from(count).ok())
            .unwrap_or(0))
    }

    fn transaction_state(&mut self) -> &mut AnsiTransactionManager {
        &mut self.transaction
    }

    fn instrumentation(&mut self) -> &mut dyn Instrumentation {
        &mut *self.instrumentation
    }

    fn set_instrumentation(&mut self, instrumentation: impl Instrumentation) {
        self.instrumentation = instrumentation.into();
    }

    fn set_prepared_statement_cache_size(&mut self, size: CacheSize) {
        self.statements.set_cache_size(size);
    }
}

/// [`Connection::open`] of what `url` gives, within its `connect_timeout`,
/// each command bounded by it too, its notices said in the process's
/// journal.
fn established(url: &str) -> ConnectionResult<Connection> {
    let given = atomos_libpq::read_conninfo(url)
        .map_err(|refused| ConnectionError::InvalidConnectionUrl(atomos_error::said(&refused)))?;
    let (deadline, within) = given
        .iter()
        .find(|(keyword, _)| keyword == "connect_timeout")
        .and_then(|(_, value)| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .and_then(|within| Some((Instant::now().checked_add(within)?, within)))
        .ok_or_else(|| {
            ConnectionError::InvalidConnectionUrl(
                "the URL names no connect_timeout of a second or more that a clock can count, \
                 which bounds the wait for the connection"
                    .to_owned(),
            )
        })?;
    let parameters: Vec<(&str, &str)> = given
        .iter()
        .map(|(keyword, value)| (keyword.as_str(), value.as_str()))
        .collect();
    Connection::open(&parameters, deadline, within, Process)
}

impl LoadConnection<DefaultLoadingMode> for Connection {
    type Cursor<'conn, 'query> = Cursor;
    type Row<'conn, 'query> = Row;

    fn load<'conn, 'query, T>(&'conn mut self, source: T) -> QueryResult<Cursor>
    where
        T: Query + QueryFragment<Pg> + QueryId + 'query,
        Pg: QueryMetadata<T::SqlType>,
    {
        self.run(&source).map(Cursor::new)
    }
}

impl GetPgMetadataCache for Connection {
    fn get_metadata_cache(&mut self) -> &mut PgMetadataCache {
        &mut self.types
    }
}

#[cfg(test)]
mod tests;
