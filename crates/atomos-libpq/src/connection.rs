// SPDX-License-Identifier: Apache-2.0

//! A connection to a PostgreSQL server, `PGconn` (`libpq-fe.h`; PostgreSQL
//! 17's documentation, sections 32.1 to 32.4): started without blocking and
//! carried on as its socket allows, waited on under the caller's deadline
//! (`connect_timeout` is "ignored when using `PQconnectPoll`", section
//! 32.1) by the one wait of the workspace, `atomos-syscall`'s `poll`; then
//! every command sent without blocking (`PQsendQuery()` and its siblings,
//! `PQflush()`) and its results read as the socket brings them
//! (`PQconsumeInput()`, `PQisBusy()`, `PQgetResult()`, section 32.4), each
//! command within the bound the connection was made with. A command past
//! its bound closes the connection, which is never used again: a server
//! that stopped answering in the middle of a result leaves it in no state
//! to take another, and the bound is where the wait is, as a caller (a
//! pool among them) cannot end a wait inside libpq from outside. libpq's
//! blocking calls, `PQexec()` and its siblings, are not bound.

use std::ffi::CString;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_foreign::{Failure, c_string};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;

use crate::answer::{Answer, Status};
use crate::diagnostic::Diagnostic;
use crate::error::{Error, allocated, said};
use crate::raw;

/// What a connection's start waits for next, `PostgresPollingStatusType`
/// (section 32.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Polling {
    /// `PGRES_POLLING_READING`: the socket to be readable.
    Reading,
    /// `PGRES_POLLING_WRITING`: the socket to be writable.
    Writing,
    /// `PGRES_POLLING_OK`: nothing; the connection is made.
    Connected,
    /// `PGRES_POLLING_FAILED`: nothing; the start failed, the connection's
    /// message says why.
    Failed,
}

/// A connection's state, `ConnStatusType` (section 32.2), as far as a
/// caller tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(alias = "ConnStatusType")]
pub enum State {
    /// `CONNECTION_OK`: made, and taking commands.
    Connected,
    /// `CONNECTION_BAD`: failed or lost -- or closed, after a command past
    /// its bound or a `COPY`.
    Failed,
    /// Any of the states of a start under way.
    Starting,
}

/// Where a connection stands in a transaction, as libpq last heard it,
/// `PGTransactionStatusType` (section 32.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(alias = "PGTransactionStatusType")]
pub enum Transaction {
    /// `PQTRANS_IDLE`: in none.
    Idle,
    /// `PQTRANS_ACTIVE`: a command is under way.
    Active,
    /// `PQTRANS_INTRANS`: in a transaction block, which goes on.
    Open,
    /// `PQTRANS_INERROR`: in a failed transaction block, which only its
    /// end leaves.
    Failed,
    /// `PQTRANS_UNKNOWN`: the connection is lost, or closed.
    Unknown,
}

/// A connection, finished when it is dropped -- or as soon as a command
/// passes its bound.
#[derive(Debug)]
#[doc(alias = "PGconn")]
pub struct Connection {
    /// The connection and its notices; none once it is closed.
    raw: Option<raw::Connection>,
    /// How long each command may take, from its send to its last result.
    within: Duration,
    /// Why it was closed, where it was.
    closed: String,
}

/// Why a command's exchange stopped before its results were all read.
#[derive(Debug)]
enum Stopped {
    /// The command's bound passed.
    Overdue,
    /// libpq refused to take the command, its message the connection's.
    Unsent,
    /// The wait on the socket failed.
    Wait(atomos_syscall_process::Errno),
}

impl Connection {
    /// `PQlibVersion()`, `PQconnectStartParams()`, `PQsetNoticeReceiver()`,
    /// `PQconnectPoll()`, `PQsocket()` and `PQsetnonblocking()` (sections
    /// 32.11, 32.1, 32.13 and 32.4): a connection made with `parameters` --
    /// libpq's keywords and their values, none expanded -- by `deadline`,
    /// its socket waited on as each poll says, as section 32.1 describes the
    /// loop; then set to send without blocking, each command it is given
    /// bounded by `within`, from its send to its last result. Every notice
    /// of the server and of libpq on it, and on every result it answers, is
    /// handed to `receiver` and to nothing else, from before the start
    /// reads a byte.
    ///
    /// # Errors
    ///
    /// [`Error::Release`] where the libpq linked is older than the release
    /// the binding is generated from, asked before anything else;
    /// [`Error::Within`] for a bound of zero, or past what the clock counts;
    /// [`Error::Text`] for a keyword or a value with a NUL;
    /// [`Error::Refused`] with libpq's words where the start fails or the
    /// connection cannot be set not to block; [`Error::Deadline`] where the
    /// deadline passes first; [`Error::Wait`] where the wait itself fails;
    /// [`Error::Foreign`] where libpq could not allocate the connection.
    #[doc(alias = "PQconnectStartParams")]
    #[doc(alias = "PQsetNoticeReceiver")]
    #[doc(alias = "PQlibVersion")]
    #[doc(alias = "PQconnectPoll")]
    #[doc(alias = "PQsocket")]
    #[doc(alias = "PQsetnonblocking")]
    pub fn connect(
        parameters: &[(&str, &str)],
        deadline: Instant,
        within: Duration,
        receiver: impl Fn(&Diagnostic) + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        // A bound of none is no "for ever", as libpq's `connect_timeout` of
        // zero is: it is refused, as one past the clock is.
        if within.is_zero() || Instant::now().checked_add(within).is_none() {
            return Err(Error::Within(within));
        }
        let mut connection = start(parameters, receiver)?;
        let message = |connection: &raw::Connection| said(connection.error_message());
        // "On the first iteration ... behave as if it last returned
        // PGRES_POLLING_WRITING" (section 32.1).
        let mut polling = Polling::Writing;
        loop {
            let ready_for = match polling {
                // Made, then set to send without blocking, which libpq
                // refuses only of a connection that failed.
                Polling::Connected if connection.set_nonblocking() => break,
                Polling::Connected | Polling::Failed => {
                    return Err(Error::Refused(message(&connection)));
                }
                Polling::Reading => PollFlags::IN,
                Polling::Writing => PollFlags::OUT,
            };
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Deadline(message(&connection)));
            }
            let socket = connection
                .socket()
                .ok_or_else(|| Error::Refused(message(&connection)))?;
            let mut waited = [PollFd::new(&socket, ready_for)];
            if poll(&mut waited, Some(&Timespec::from(left)))? > 0 {
                polling = connection.poll();
            }
        }
        Ok(Self {
            raw: Some(connection),
            within,
            closed: String::new(),
        })
    }

    /// `PQstatus()` (section 32.2): the connection's state; failed once it
    /// is closed.
    #[doc(alias = "PQstatus")]
    #[must_use]
    pub fn state(&self) -> State {
        self.raw
            .as_ref()
            .map_or(State::Failed, raw::Connection::state)
    }

    /// `PQtransactionStatus()` (section 32.2): where the connection stands
    /// in a transaction, as libpq last heard it; unknown once it is closed.
    #[doc(alias = "PQtransactionStatus")]
    #[must_use]
    pub fn transaction(&self) -> Transaction {
        self.raw
            .as_ref()
            .map_or(Transaction::Unknown, raw::Connection::transaction)
    }

    /// `PQerrorMessage()` (section 32.2): the connection's last message, as
    /// libpq words it; once it is closed, why.
    #[doc(alias = "PQerrorMessage")]
    #[must_use]
    pub fn message(&self) -> String {
        self.raw.as_ref().map_or_else(
            || self.closed.clone(),
            |connection| said(connection.error_message()),
        )
    }

    /// The bound each command is given, from its send to its last result.
    #[must_use]
    pub fn within(&self) -> Duration {
        self.within
    }

    /// `PQsendQuery()` (section 32.4): `command` sent in the simple protocol
    /// -- one or more statements, its result in text -- and its last
    /// result read, as `PQexec()` would answer it, within the connection's
    /// bound.
    ///
    /// # Errors
    ///
    /// [`Error::Text`] for a command with a NUL; [`Error::Closed`] once the
    /// connection is closed; [`Error::Overdue`] where the bound passes, the
    /// connection then closed; [`Error::Wait`] where the wait on its socket
    /// fails, the connection then closed too; [`Error::Foreign`] where
    /// libpq refused to take the command or answered no result, with the
    /// connection's message. A send cut short -- the server gone while the
    /// command was sent -- is none of these: libpq's own error result is
    /// answered, of [`Status::FatalError`], and the connection is left
    /// [`State::Failed`], as `PQgetResult()` answers after a write that
    /// failed (PostgreSQL 17.12, `fe-exec.c`).
    #[doc(alias = "PQsendQuery")]
    pub fn execute(&mut self, command: &str) -> Result<Answer, Error> {
        let command = c_string(command)?;
        self.exchange("PQsendQuery", |connection| connection.send(&command))
    }

    /// `PQsendQueryParams()` (section 32.4): `command`, one statement, sent
    /// with `values` of `types` (an OID each, `0` where the server infers
    /// it), none for SQL's NULL, all in binary, and its result asked for in
    /// binary -- the server's unnamed statement, prepared and run at once.
    ///
    /// # Errors
    ///
    /// [`Error::Types`], [`Error::Parameters`] and [`Error::Length`] where
    /// the parameters are not as libpq takes them; the rest as
    /// [`Connection::execute`].
    #[doc(alias = "PQsendQueryParams")]
    pub fn execute_with(
        &mut self,
        command: &str,
        types: &[u32],
        values: &[Option<&[u8]>],
    ) -> Result<Answer, Error> {
        let parameters = parameters(types, values)?;
        let command = c_string(command)?;
        self.exchange("PQsendQueryParams", |connection| {
            connection.send_with(&command, &parameters)
        })
    }

    /// `PQsendPrepare()` (section 32.4): `command`, one statement, prepared
    /// on the server as `name`, its parameters of `types`.
    ///
    /// # Errors
    ///
    /// [`Error::Parameters`] for more types than a command takes; the rest
    /// as [`Connection::execute`].
    #[doc(alias = "PQsendPrepare")]
    pub fn prepare(&mut self, name: &str, command: &str, types: &[u32]) -> Result<Answer, Error> {
        let values = vec![None; types.len()];
        let parameters = parameters(types, &values)?;
        let name = c_string(name)?;
        let command = c_string(command)?;
        self.exchange("PQsendPrepare", |connection| {
            connection.send_prepare(&name, &command, &parameters)
        })
    }

    /// `PQsendQueryPrepared()` (section 32.4): the statement prepared as
    /// `name` run with `values`, each of the type it was prepared with, none
    /// for SQL's NULL, all in binary, and its result asked for in binary.
    ///
    /// # Errors
    ///
    /// [`Error::Parameters`] and [`Error::Length`] where the values are not
    /// as libpq takes them; the rest as [`Connection::execute`].
    #[doc(alias = "PQsendQueryPrepared")]
    pub fn execute_prepared(
        &mut self,
        name: &str,
        values: &[Option<&[u8]>],
    ) -> Result<Answer, Error> {
        let types = vec![0; values.len()];
        let parameters = parameters(&types, values)?;
        let name = c_string(name)?;
        self.exchange("PQsendQueryPrepared", |connection| {
            connection.send_prepared(&name, &parameters)
        })
    }

    /// A command handed to libpq by `send` (the call `call`), sent and its
    /// last result read within the connection's bound, as `PQexec()` keeps
    /// the last (PostgreSQL 17.12, `fe-exec.c`, `PQexecFinish()`). A bound
    /// that passes, a wait on the socket that fails -- each leaving libpq in
    /// the middle of the command -- and a `COPY` that begins, which this
    /// connection takes no part of, close the connection. A panic of the
    /// receiver during the exchange is resumed once it has ended (PQ-8).
    fn exchange(
        &mut self,
        call: &'static str,
        send: impl FnOnce(&mut raw::Connection) -> bool,
    ) -> Result<Answer, Error> {
        let within = self.within;
        let Some(connection) = self.raw.as_mut() else {
            return Err(Error::Closed(self.closed.clone()));
        };
        let deadline = Instant::now()
            .checked_add(within)
            .ok_or(Error::Within(within))?;
        let exchanged = if send(connection) {
            exchanged(connection, deadline)
        } else {
            Err(Stopped::Unsent)
        };
        let (answered, closing) =
            answered(call, within, exchanged, || said(connection.error_message()));
        // Resumed from the connection closed, which the unwind then drops,
        // or from the one that serves on: there is one or the other.
        let closed = closing.and_then(|why| self.close(why));
        closed
            .iter()
            .chain(&self.raw)
            .for_each(raw::Connection::resume);
        answered
    }

    /// The connection finished, never to be used again, and `why`: what
    /// it was, to be dropped by the caller.
    fn close(&mut self, why: String) -> Option<raw::Connection> {
        self.closed = why;
        self.raw.take()
    }
}

/// What the exchange of `call`, bounded by `within`, came to, `exchanged`:
/// the caller's answer, and why the connection is closed where it is to be;
/// libpq's message, `message`, where libpq failed the call. A wait that
/// fails and a bound that passes leave libpq in the middle of the command,
/// and a `COPY` that begins is one this connection takes no part of: each
/// closes the connection.
fn answered(
    call: &'static str,
    within: Duration,
    exchanged: Result<Option<raw::Answer>, Stopped>,
    message: impl FnOnce() -> String,
) -> (Result<Answer, Error>, Option<String>) {
    match exchanged {
        Ok(Some(answer)) => {
            let answer = Answer::new(answer);
            let copying = matches!(
                answer.status(),
                Status::CopyIn | Status::CopyOut | Status::CopyBoth
            );
            let closing =
                copying.then(|| "a COPY began, which this connection takes no part of".to_owned());
            (Ok(answer), closing)
        }
        Ok(None) | Err(Stopped::Unsent) => {
            (Err(Error::Foreign(Failure::new(call, 0, message()))), None)
        }
        Err(Stopped::Wait(errno)) => (
            Err(Error::Wait(errno)),
            Some(format!("waiting on its socket for {call}'s answer failed")),
        ),
        Err(Stopped::Overdue) => (
            Err(Error::Overdue { call, within }),
            Some(format!("{call} had no answer within {within:?}")),
        ),
    }
}

/// `PQlibVersion()`, `PQconnectStartParams()` and `PQsetNoticeReceiver()`:
/// a connection begun, its notices handed to `receiver`;
/// [`Connection::connect`] carries it on.
fn start(
    parameters: &[(&str, &str)],
    receiver: impl Fn(&Diagnostic) + Send + Sync + 'static,
) -> Result<raw::Connection, Error> {
    released(raw::library_version())?;
    let (keywords, values): (Vec<CString>, Vec<CString>) = parameters
        .iter()
        .map(|(keyword, value)| Ok((c_string(keyword)?, c_string(value)?)))
        .collect::<Result<Vec<_>, Error>>()?
        .into_iter()
        .unzip();
    let notices = Arc::new(raw::Notices::new(Box::new(receiver)));
    let raw = allocated(
        raw::Connection::start(&keywords, &values, notices),
        "PQconnectStartParams",
    )?;
    Ok(raw)
}

/// The libpq linked, of the release `found` (`PQlibVersion()`), refused
/// where it is older than the release the binding is generated from.
fn released(found: i32) -> Result<(), Error> {
    if found < crate::RELEASE {
        return Err(Error::Release { found });
    }
    Ok(())
}

/// What a command handed to `connection` came to by `deadline`: sent whole
/// by `PQflush()`, or as far as the connection let it, waiting for the
/// socket to take more and reading what it brings meanwhile, as section
/// 32.4 asks of a connection that does not block; then each result read
/// once `PQisBusy()` says it is whole, the socket waited on for more, until
/// `PQgetResult()` answers none. The last is kept, as `PQexec()` keeps it;
/// a `COPY` and a connection lost end the reading, as they end
/// `PQexec()`'s.
fn exchanged(
    connection: &mut raw::Connection,
    deadline: Instant,
) -> Result<Option<raw::Answer>, Stopped> {
    // A send that fails -- `PQflush()` failed, or `PQconsumeInput()`'s own
    // flush dropped what was left -- leaves the reading to find why, as
    // libpq's `PQgetResult()` does after a write that failed (PostgreSQL
    // 17.12, `fe-exec.c`): the server's last words, or the connection lost.
    while connection.flush() == raw::Flushed::Waiting {
        // What the server sent meanwhile is read, whichever the socket was
        // ready for: with nothing to read, libpq reads nothing (section
        // 32.4).
        waited(connection, PollFlags::IN | PollFlags::OUT, deadline)?;
        connection.consume();
    }
    let mut last = None;
    loop {
        if connection.busy() {
            if !waited(connection, PollFlags::IN, deadline)?.is_empty() {
                // A read that fails loses the connection, which libpq then
                // answers as its result.
                connection.consume();
            }
            continue;
        }
        let Some(answer) = connection.next_result() else {
            return Ok(last);
        };
        let ends = matches!(
            answer.status(),
            Status::CopyIn | Status::CopyOut | Status::CopyBoth
        ) || connection.state() == State::Failed;
        last = Some(answer);
        if ends {
            return Ok(last);
        }
    }
}

/// `connection`'s socket waited on for `ready_for` until `deadline`: what
/// it is ready for, none where the wait ended without; past the deadline,
/// the command's bound has passed. A connection with no socket is lost,
/// which libpq says as its result: it is not waited on.
fn waited(
    connection: &raw::Connection,
    ready_for: PollFlags,
    deadline: Instant,
) -> Result<PollFlags, Stopped> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(Stopped::Overdue);
    }
    connection.socket().map_or(Ok(ready_for), |socket| {
        let mut waited = [PollFd::new(&socket, ready_for)];
        poll(&mut waited, Some(&Timespec::from(left))).map_err(Stopped::Wait)?;
        Ok(waited[0].revents())
    })
}

/// `values` of `types` as libpq takes them.
fn parameters<'a>(
    types: &'a [u32],
    values: &'a [Option<&'a [u8]>],
) -> Result<raw::Parameters<'a>, Error> {
    raw::Parameters::new(types, values).map_err(|unbound| match unbound {
        raw::Unbound::Count(count) => Error::Parameters { count },
        raw::Unbound::Length(length) => Error::Length { length },
        raw::Unbound::Types { types, values } => Error::Types { types, values },
    })
}

/// `PQconninfoParse()` (section 32.1): the keywords and values a connection
/// string gives -- `key=value` pairs or a `postgresql://` URI --, in
/// libpq's order of its keywords, read by libpq's own parser.
///
/// # Errors
///
/// [`Error::Text`] for a string with a NUL; [`Error::Conninfo`] with
/// libpq's words where it refuses the string, or a keyword or value is not
/// UTF-8.
#[doc(alias = "PQconninfoParse")]
pub fn read_conninfo(conninfo: &str) -> Result<Vec<(String, String)>, Error> {
    let conninfo = c_string(conninfo)?;
    let given = raw::conninfo(&conninfo).map_err(|message| Error::Conninfo(said(message)))?;
    given
        .into_iter()
        .map(|(keyword, value)| {
            let text = |bytes: Vec<u8>| {
                String::from_utf8(bytes)
                    .map_err(|_| Error::Conninfo("a keyword or a value is not UTF-8".to_owned()))
            };
            Ok((text(keyword)?, text(value)?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    use atomos_foreign::Failure;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{Connection, Error, Stopped, answered, parameters, read_conninfo, released};
    use crate::raw;

    /// Verifies: REQ-DATABASE-210. Technique: error guessing -- a socket's
    /// directory that does not exist. Oracle: libpq's documentation of a
    /// start (section 32.1) -- a start that fails at once is the
    /// connection's state, said in libpq's words, which name the socket.
    #[test]
    fn a_start_with_no_server_is_refused_in_libpq_s_words() {
        let Err(Error::Refused(refused)) = Connection::connect(
            &[("host", "/nonexistent/atomos-libpq"), ("dbname", "items")],
            Instant::now() + Timeout::Answer.duration(),
            Timeout::Answer.duration(),
            |_| {},
        ) else {
            panic!("a start with no server is refused");
        };
        assert!(refused.contains("/nonexistent/atomos-libpq"), "{refused}");
    }

    /// Verifies: REQ-DATABASE-210. Technique: boundary values -- a socket
    /// that takes the connection and never answers, and a deadline that has
    /// come. Oracle: the specification -- the start waits on libpq's socket
    /// only while its deadline has not come, and ends with what libpq says of
    /// how far it came.
    #[test]
    fn a_start_whose_deadline_has_come_ends_without_waiting() {
        let directory = tempfile::tempdir().expect("a directory");
        let _silent = UnixListener::bind(directory.path().join(".s.PGSQL.5432")).expect("bound");
        let host = directory.path().to_str().expect("UTF-8");
        let ended = Connection::connect(
            &[("host", host), ("user", "u"), ("dbname", "d")],
            Instant::now(),
            Timeout::Answer.duration(),
            |_| {},
        );
        assert!(matches!(ended, Err(Error::Deadline(_))), "{ended:?}");
    }

    /// Verifies: REQ-DATABASE-210. Technique: boundary values -- a socket
    /// that takes the connection and never answers, and a deadline a moment
    /// ahead. Oracle: the specification -- the start waits on libpq's socket
    /// no longer than its deadline, and ends with what libpq says of how far
    /// it came.
    #[test]
    fn a_start_the_server_never_answers_ends_at_its_deadline() {
        let directory = tempfile::tempdir().expect("a directory");
        let _silent = UnixListener::bind(directory.path().join(".s.PGSQL.5432")).expect("bound");
        let host = directory.path().to_str().expect("UTF-8");
        let began = Instant::now();
        let deadline = began + Timeout::Answer.duration() / 300;
        let ended = Connection::connect(
            &[("host", host), ("user", "u"), ("dbname", "d")],
            deadline,
            Timeout::Answer.duration(),
            |_| {},
        );
        assert!(matches!(ended, Err(Error::Deadline(_))), "{ended:?}");
        assert!(Instant::now() >= deadline, "{:?}", began.elapsed());
    }

    /// Verifies: REQ-DATABASE-200. Technique: error guessing -- a NUL in a
    /// keyword and in a value. Oracle: the specification -- C would end a
    /// text at its NUL, so a keyword or a value holding one is refused
    /// before libpq is asked.
    #[test]
    fn a_keyword_or_a_value_with_a_nul_is_refused_before_libpq_is_asked() {
        for parameters in [[("host\0", "/run/db")], [("host", "/run\0/db")]] {
            let refused = Connection::connect(
                &parameters,
                Instant::now() + Timeout::Answer.duration(),
                Timeout::Answer.duration(),
                |_| {},
            );
            assert!(
                matches!(refused, Err(Error::Text(_))),
                "{parameters:?}: {refused:?}"
            );
        }
    }

    /// Verifies: REQ-DATABASE-200. Technique: boundary values -- the
    /// release one below the binding's, and the binding's. Oracle: the
    /// specification -- a libpq older than the release the binding is
    /// generated from is refused, naming the release found; that release
    /// and newer are taken.
    #[test]
    fn a_libpq_older_than_the_binding_s_release_is_refused() {
        assert_eq!(
            released(crate::RELEASE - 1),
            Err(Error::Release {
                found: crate::RELEASE - 1
            })
        );
        assert_eq!(released(crate::RELEASE), Ok(()));
    }

    /// Verifies: REQ-DATABASE-211. Technique: equivalence partitioning --
    /// an exchange ended by a wait that failed, by its bound, and by libpq
    /// answering no result. Oracle: the specification -- a failed wait and
    /// a bound passed leave libpq in the middle of the command, so each
    /// closes the connection, saying why; libpq's failure is said in its
    /// words, and the connection serves on.
    #[test]
    fn an_exchange_that_did_not_end_in_a_result_is_said_and_closes_as_it_must() {
        let within = Timeout::Answer.duration();
        let (failed, closing) = answered(
            "PQsendQuery",
            within,
            Err(Stopped::Wait(Errno::NOMEM)),
            String::new,
        );
        assert!(
            matches!(failed, Err(Error::Wait(errno)) if errno == Errno::NOMEM),
            "{failed:?}"
        );
        assert_eq!(
            closing.as_deref(),
            Some("waiting on its socket for PQsendQuery's answer failed")
        );
        let (overdue, closing) =
            answered("PQsendQuery", within, Err(Stopped::Overdue), String::new);
        assert!(
            matches!(overdue, Err(Error::Overdue { call: "PQsendQuery", within: bound })
                if bound == within),
            "{overdue:?}"
        );
        assert_eq!(
            closing,
            Some(format!("PQsendQuery had no answer within {within:?}"))
        );
        let (lost, closing) = answered("PQsendQuery", within, Ok(None), || "lost".to_owned());
        assert_eq!(
            lost.err(),
            Some(Error::Foreign(Failure::new("PQsendQuery", 0, "lost")))
        );
        assert_eq!(closing, None);
    }

    /// Verifies: REQ-DATABASE-211. Technique: boundary values -- a bound
    /// past what the clock counts, and a bound of zero. Oracle: the
    /// specification -- every command has a bound the clock can count and
    /// a command can meet, and none means "for ever": a bound past the
    /// clock's, or of zero -- which libpq's `connect_timeout` reads as
    /// "wait indefinitely" -- is refused before libpq is asked.
    #[test]
    fn a_bound_the_clock_cannot_count_is_refused() {
        for within in [Duration::MAX, Duration::ZERO] {
            let refused = Connection::connect(
                &[("host", "/nonexistent/atomos-libpq")],
                Instant::now() + Timeout::Answer.duration(),
                within,
                |_| {},
            );
            assert!(
                matches!(refused, Err(Error::Within(bound)) if bound == within),
                "{within:?}: {refused:?}"
            );
        }
    }

    /// Verifies: REQ-DATABASE-204, PQ-10. Technique: equivalence
    /// partitioning -- keywords and values, a URI, an empty string and two
    /// refused strings. Oracle: libpq's documentation of connection strings
    /// (PostgreSQL 17, section 32.1.1) -- each keyword given is answered
    /// with its value, none not given, and a keyword libpq does not know or
    /// a URI it cannot read is refused in its words.
    #[test]
    fn a_connection_string_is_read_by_libpq_s_own_parser() {
        let given =
            read_conninfo("host=/run/db port=5432 dbname=items connect_timeout=5").expect("parsed");
        let named = |keyword: &str| {
            given
                .iter()
                .find(|(given, _)| given == keyword)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(
            (
                named("host"),
                named("port"),
                named("dbname"),
                named("connect_timeout")
            ),
            (Some("/run/db"), Some("5432"), Some("items"), Some("5"))
        );
        assert_eq!(named("user"), None);
        let uri = read_conninfo("postgresql://writer@%2Frun%2Fdb/items?connect_timeout=3")
            .expect("parsed");
        assert!(
            uri.contains(&("host".to_owned(), "/run/db".to_owned())),
            "{uri:?}"
        );
        assert!(
            uri.contains(&("user".to_owned(), "writer".to_owned())),
            "{uri:?}"
        );
        assert!(
            uri.contains(&("connect_timeout".to_owned(), "3".to_owned())),
            "{uri:?}"
        );
        assert_eq!(read_conninfo("").expect("parsed"), Vec::new());
        let Err(Error::Conninfo(refused)) = read_conninfo("nonsense=1") else {
            panic!("an unknown keyword is refused");
        };
        assert!(refused.contains("nonsense"), "{refused}");
        assert!(matches!(
            read_conninfo("postgresql://[::1"),
            Err(Error::Conninfo(_))
        ));
        assert!(matches!(read_conninfo("host=a\0b"), Err(Error::Text(_))));
        // A URI's value is percent-decoded by libpq into bytes of any kind.
        assert_eq!(
            read_conninfo("postgresql:///items?application_name=%FF"),
            Err(Error::Conninfo(
                "a keyword or a value is not UTF-8".to_owned()
            ))
        );
    }

    /// Verifies: REQ-DATABASE-202, PQ-7. Technique: boundary values -- the
    /// most parameters a command takes and one more, types and values of
    /// two counts. Oracle: the protocol's 16-bit count of a `Bind`'s
    /// parameters (PostgreSQL 17's documentation, section 53.7).
    #[test]
    fn parameters_are_bounded_by_the_protocol_s_count() {
        let most = vec![None; raw::MOST_PARAMETERS];
        let types = vec![0; raw::MOST_PARAMETERS + 1];
        assert!(parameters(&types[..raw::MOST_PARAMETERS], &most).is_ok());
        let more = vec![None; raw::MOST_PARAMETERS + 1];
        assert!(matches!(
            parameters(&types, &more),
            Err(Error::Parameters { count }) if count == raw::MOST_PARAMETERS + 1
        ));
        assert!(matches!(
            parameters(&types[..1], &[None, None]),
            Err(Error::Types {
                types: 1,
                values: 2
            })
        ));
    }

    /// Verifies: REQ-DATABASE-202, PQ-7. Technique: boundary values -- a
    /// value of the most bytes an `int` counts and one more, in memory the
    /// allocator zeroes without touching it. Oracle: libpq's `int` lengths
    /// (`libpq-fe.h`, `PQexecParams()`'s `paramLengths`).
    #[test]
    fn a_value_is_bounded_by_the_length_libpq_counts() {
        let most = usize::try_from(i32::MAX).expect("an int's most");
        let large = vec![0_u8; most + 1];
        assert!(parameters(&[0], &[Some(&large[..most])]).is_ok());
        assert!(matches!(
            parameters(&[0], &[Some(&large)]),
            Err(Error::Length { length }) if length == most + 1
        ));
    }
}
