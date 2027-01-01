// SPDX-License-Identifier: Apache-2.0

//! A server the test plays: PostgreSQL's protocol 3.0 spoken on a Unix
//! socket in a directory of the test's own, each command answered as the
//! test says, so that a client library's every branch is reached without a
//! server -- a row of any type and length, a notice between rows, an error
//! with any field, a server that closes the connection halfway through an
//! answer or stops answering there (decision 0422 section 7, atomos-libpq's
//! tests).
//!
//! It is no oracle: what a real server answers is the PostgreSQL oracle's
//! ([`crate::postgres`]), whose tests run in the mechanism stage. The
//! stand-in says what the test tells it to say, and keeps what the client
//! asked, so that the test holds the client to the bytes it sent.
//!
//! A connection is logged in without a password: `AuthenticationOk`, the
//! settings a client reads, a key, `ReadyForQuery`. A simple query is
//! answered by the test's answer and `ReadyForQuery`; an extended cycle --
//! `Parse`, `Bind`, `Describe`, `Execute`, up to its `Sync` -- by
//! `ParseComplete` and `BindComplete` for each, then the test's answer and
//! `ReadyForQuery`; a cycle that executes nothing, a statement prepared,
//! by those alone.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_pgwire::backend::{self, Status};
use atomos_pgwire::frame;
use atomos_pgwire::frontend::{self, Message};
use atomos_pgwire::startup::{self, Packet};
use atomos_serving::accepting::Listener as _;

use crate::shallow::Directory;
use crate::timeout::Timeout;

/// The port a client names, whose socket the directory holds.
pub const PORT: u16 = 5432;

/// What a client asked in one cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// A simple query's text.
    Query(String),
    /// An extended cycle: the statement's text where the cycle parsed one,
    /// the name of the statement bound, the values bound, each with its
    /// format (1 binary), and whether a portal was executed.
    Extended {
        /// The text of the statement parsed in the cycle, if one was.
        parsed: Option<String>,
        /// The name of the statement parsed or bound, empty for the
        /// unnamed one.
        statement: String,
        /// The values bound, `None` a null, each with its format.
        values: Vec<(i16, Option<Vec<u8>>)>,
        /// Whether the cycle executed a portal.
        executed: bool,
    },
}

impl Asked {
    /// The text of the statement asked: the query's, or the one the
    /// statement bound was parsed with on this connection.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        match self {
            Asked::Query(sql) => Some(sql),
            Asked::Extended { parsed, .. } => parsed.as_deref(),
        }
    }
}

/// What the stand-in answers a cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// The messages written, then `ReadyForQuery` with the status.
    Answer(Vec<u8>, Status),
    /// The messages written, and the connection closed.
    Close(Vec<u8>),
    /// The messages written, and nothing more: the server stops answering,
    /// in the middle of a result where the messages begin one, and waits
    /// for the client to close the connection.
    Stall(Vec<u8>),
}

/// The test's answer to each cycle, by what it asked.
pub type Answers = dyn Fn(&Asked) -> Reply + Send + Sync;

/// A server the test plays, taking so many connections.
#[derive(Debug)]
pub struct StandIn {
    /// The directory its socket is in.
    directory: Directory,
    /// The thread that serves, handing back every cycle asked.
    serving: JoinHandle<Vec<Asked>>,
    /// What says the thread has ended: it hangs up.
    ended: Receiver<()>,
    /// The connections a deaf server holds open, unread, until it is
    /// finished or dropped.
    kept: Arc<Mutex<Vec<Connection>>>,
}

impl StandIn {
    /// A server listening in a directory of its own, serving `connections`
    /// connections one after the other, each cycle answered by `answers`.
    ///
    /// # Panics
    ///
    /// Where no directory or socket can be made.
    #[must_use]
    pub fn start(connections: usize, answers: Box<Answers>) -> StandIn {
        StandIn::serving(connections, move |stream| served(stream, &*answers))
    }

    /// A server listening in a directory of its own that logs one client
    /// in, reads `bytes` of what it sends after, and closes the connection
    /// on the rest unread: a client left sending a command the server
    /// stopped reading.
    ///
    /// # Panics
    ///
    /// Where no directory or socket can be made.
    #[must_use]
    pub fn closing_after(bytes: usize) -> StandIn {
        StandIn::serving(1, move |stream| {
            let mut connection = Connection::new(stream);
            connection.log_in();
            while connection.inbound.len() < bytes && connection.more() {}
            Vec::new()
        })
    }

    /// A server listening in a directory of its own that logs one client
    /// in and reads nothing more, the connection held open until the server
    /// is finished: a client left sending a command the socket takes no
    /// more of.
    ///
    /// # Panics
    ///
    /// Where no directory or socket can be made.
    #[must_use]
    pub fn deaf() -> StandIn {
        let kept = Arc::new(Mutex::new(Vec::new()));
        let keeping = Arc::clone(&kept);
        let mut server = StandIn::serving(1, move |stream| {
            let mut connection = Connection::new(stream);
            connection.log_in();
            keeping
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(connection);
            Vec::new()
        });
        server.kept = kept;
        server
    }

    /// A server listening in a directory of its own, serving `connections`
    /// connections one after the other by `serve`.
    fn serving(
        connections: usize,
        serve: impl Fn(UnixStream) -> Vec<Asked> + Send + 'static,
    ) -> StandIn {
        let directory =
            crate::shallow::directory("postgres").expect("a directory of the test's own");
        let listener = UnixListener::bind(directory.path().join(format!(".s.PGSQL.{PORT}")))
            .expect("a socket");
        let (ending, ended) = mpsc::channel::<()>();
        let serving = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for _ in 0..connections {
                asked.extend(serve(accepted(&listener)));
            }
            // Hung up as the thread ends -- here, or as a panic unwinds
            // it: the word `finish` waits for.
            drop(ending);
            asked
        });
        StandIn {
            directory,
            serving,
            ended,
            kept: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// The directory a client names as its host.
    #[must_use]
    pub fn directory(&self) -> &Path {
        self.directory.path()
    }

    /// Every cycle asked, once every connection ended.
    ///
    /// # Panics
    ///
    /// Where the server's thread failed -- a client's bytes that do not
    /// frame, a socket that failed -- or has not ended within
    /// [`Timeout::Answer`].
    #[expect(
        clippy::must_use_candidate,
        reason = "a test finishes its server for the server's own checks too, and reads nothing it asked"
    )]
    pub fn finish(self) -> Vec<Asked> {
        self.finish_within(Timeout::Answer.duration())
    }

    /// Every cycle asked, once every connection ended within `bound`.
    fn finish_within(self, bound: Duration) -> Vec<Asked> {
        if let Err(RecvTimeoutError::Timeout) = self.ended.recv_timeout(bound) {
            panic!(
                "the server did not end within {bound:?}: a connection awaited never came, or a \
                 client never hung up"
            );
        }
        self.serving
            .join()
            .unwrap_or_else(|failure| std::panic::resume_unwind(failure))
    }
}

/// The next client of `listener`, which waits for one: accepted by
/// atomos-serving's one accept (decision 0381).
fn accepted(listener: &UnixListener) -> UnixStream {
    listener
        .accept_stream()
        .expect("a connection")
        .expect("a connection, the socket waiting for one")
}

/// `connection` served to its end: what it asked.
fn served(stream: UnixStream, answers: &Answers) -> Vec<Asked> {
    let mut connection = Connection::new(stream);
    connection.log_in();
    let mut asked = Vec::new();
    let mut statements: Vec<(String, String)> = Vec::new();
    let mut cycle = Cycle::default();
    let mut status = Status::Idle;
    while let Some((tag, body)) = connection.message() {
        let message = frontend::read(tag, &body).expect("a client's message");
        let ended = match message {
            Message::Query { sql } => (Asked::Query(text(sql)), Vec::new()),
            Message::Parse { statement, sql, .. } => {
                let (statement, sql) = (text(statement), text(sql));
                statements.retain(|(named, _)| *named != statement);
                statements.push((statement.clone(), sql.clone()));
                cycle.statement = statement;
                cycle.parsed = Some(sql);
                cycle.acknowledged.extend(backend::write_parse_complete());
                continue;
            }
            Message::Bind {
                statement, rest, ..
            } => {
                cycle.statement = text(statement);
                cycle.values = bound(rest);
                cycle.acknowledged.extend(frame::write(b'2', &[]));
                continue;
            }
            Message::Execute { .. } => {
                cycle.executed = true;
                continue;
            }
            Message::Sync => std::mem::take(&mut cycle).asked(&statements),
            Message::Terminate => break,
            _ => continue,
        };
        let (ended, acknowledged) = ended;
        // A cycle that executes nothing -- a statement prepared -- is
        // acknowledged alone.
        let reply = match ended {
            Asked::Extended {
                executed: false, ..
            } => Reply::Answer(Vec::new(), status),
            _ => answers(&ended),
        };
        asked.push(ended);
        connection.write(&acknowledged);
        match reply {
            Reply::Answer(messages, now) => {
                status = now;
                connection.write(&messages);
                connection.write(&backend::write_ready_for_query(now));
            }
            Reply::Close(messages) => {
                connection.write(&messages);
                break;
            }
            Reply::Stall(messages) => {
                connection.write(&messages);
                while connection.message().is_some() {}
                break;
            }
        }
    }
    asked
}

/// An extended cycle so far.
#[derive(Debug, Default)]
struct Cycle {
    /// The statement parsed, if one was.
    parsed: Option<String>,
    /// The statement named.
    statement: String,
    /// The values bound.
    values: Vec<(i16, Option<Vec<u8>>)>,
    /// Whether a portal was executed.
    executed: bool,
    /// What the server acknowledges of it before the answer.
    acknowledged: Vec<u8>,
}

impl Cycle {
    /// The cycle as asked, its statement's text read from `statements`
    /// where it parsed none, and what the server acknowledges of it.
    fn asked(self, statements: &[(String, String)]) -> (Asked, Vec<u8>) {
        let parsed = self.parsed.or_else(|| {
            statements
                .iter()
                .find(|(named, _)| *named == self.statement)
                .map(|(_, sql)| sql.clone())
        });
        let asked = Asked::Extended {
            parsed,
            statement: self.statement,
            values: self.values,
            executed: self.executed,
        };
        (asked, self.acknowledged)
    }
}

/// The values a `Bind`'s body after its two names binds, each with its
/// format: a count of formats and each, a count of values and each as its
/// length, -1 a null, and its bytes.
fn bound(rest: &[u8]) -> Vec<(i16, Option<Vec<u8>>)> {
    let mut at = 0;
    let mut take = |count: usize| {
        let taken = &rest[at..at + count];
        at += count;
        taken
    };
    let short = |bytes: &[u8]| i16::from_be_bytes([bytes[0], bytes[1]]);
    let formats: Vec<i16> = (0..short(take(2))).map(|_| short(take(2))).collect();
    let count = short(take(2));
    let mut values = Vec::new();
    for index in 0..usize::try_from(count).expect("a count") {
        let format = match formats.len() {
            0 => 0,
            1 => formats[0],
            _ => formats[index],
        };
        let length = take(4);
        let length = i32::from_be_bytes([length[0], length[1], length[2], length[3]]);
        let value = usize::try_from(length)
            .ok()
            .map(|length| take(length).to_vec());
        values.push((format, value));
    }
    values
}

/// Bytes a client sent as text.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// One connection's socket, and what it read that makes no whole message
/// yet.
#[derive(Debug)]
struct Connection {
    /// The socket, each read bounded.
    stream: Uninterrupted<UnixStream>,
    /// Bytes read and not yet framed.
    inbound: Vec<u8>,
}

impl Connection {
    /// `stream`, each read bounded by [`Timeout::Answer`].
    fn new(stream: UnixStream) -> Connection {
        Connection {
            stream: Uninterrupted::new(stream, Timeout::Answer.duration()),
            inbound: Vec::new(),
        }
    }

    /// The client's startup read, and its login answered.
    fn log_in(&mut self) {
        let packet = loop {
            if let Some(length) = startup::length(&self.inbound).expect("a startup packet")
                && self.inbound.len() >= length
            {
                let packet: Vec<u8> = self.inbound.drain(..length).collect();
                break startup::read(&packet).expect("a startup packet");
            }
            assert!(self.more(), "the client closed before its startup");
        };
        assert!(
            matches!(packet, Packet::Startup(_)),
            "a startup message: {packet:?}"
        );
        let mut answer = backend::write_authentication_ok();
        for (name, value) in [
            ("server_version", "17.0"),
            ("client_encoding", "UTF8"),
            ("standard_conforming_strings", "on"),
            ("integer_datetimes", "on"),
        ] {
            answer.extend(backend::write_parameter_status(
                name.as_bytes(),
                value.as_bytes(),
            ));
        }
        answer.extend(backend::write_backend_key_data(1, &[0; 4]));
        answer.extend(backend::write_ready_for_query(Status::Idle));
        self.write(&answer);
    }

    /// The client's next message, its type and body; `None` once it
    /// closed the connection.
    fn message(&mut self) -> Option<(u8, Vec<u8>)> {
        loop {
            if let frame::Next::Whole(whole) =
                frame::next(&self.inbound, frame::LONGEST).expect("a client's frame")
            {
                let message = (whole.tag, whole.body.to_vec());
                let size = whole.size();
                self.inbound.drain(..size);
                return Some(message);
            }
            if !self.more() {
                return None;
            }
        }
    }

    /// More of the client's bytes: whether there were any.
    fn more(&mut self) -> bool {
        let mut chunk = vec![0; 64 * 1024];
        let read = self.stream.read(&mut chunk).expect("the client's bytes");
        self.inbound.extend_from_slice(&chunk[..read]);
        read > 0
    }

    /// `bytes` written whole; a client gone takes none.
    fn write(&mut self, bytes: &[u8]) {
        drop(self.stream.write_all(bytes));
    }
}

/// A `RowDescription` of `columns`, each its name, its type's OID and its
/// format (1 binary).
///
/// # Panics
///
/// For more columns than the protocol counts.
#[must_use]
pub fn row_description(columns: &[(&str, u32, i16)]) -> Vec<u8> {
    let mut body = u16::try_from(columns.len())
        .expect("a count of columns")
        .to_be_bytes()
        .to_vec();
    for (name, kind, format) in columns {
        body.extend(name.as_bytes());
        body.push(0);
        body.extend(0_u32.to_be_bytes());
        body.extend(0_i16.to_be_bytes());
        body.extend(kind.to_be_bytes());
        body.extend((-1_i16).to_be_bytes());
        body.extend((-1_i32).to_be_bytes());
        body.extend(format.to_be_bytes());
    }
    frame::write(b'T', &body)
}

/// A `DataRow` of `values`, `None` a null.
///
/// # Panics
///
/// For more values, or a longer one, than the protocol counts.
#[must_use]
pub fn data_row(values: &[Option<&[u8]>]) -> Vec<u8> {
    let mut body = u16::try_from(values.len())
        .expect("a count of values")
        .to_be_bytes()
        .to_vec();
    for value in values {
        match value {
            None => body.extend((-1_i32).to_be_bytes()),
            Some(bytes) => {
                body.extend(i32::try_from(bytes.len()).expect("a length").to_be_bytes());
                body.extend(*bytes);
            }
        }
    }
    frame::write(b'D', &body)
}

/// A `CommandComplete` with its tag, `SELECT 1` or `INSERT 0 2`.
#[must_use]
pub fn complete(tag: &str) -> Vec<u8> {
    let mut body = tag.as_bytes().to_vec();
    body.push(0);
    frame::write(b'C', &body)
}

/// An `ErrorResponse` (`E`) or a `NoticeResponse` (`N`) of `fields`, each
/// its code and its text.
#[must_use]
pub fn fields(kind: u8, fields: &[(u8, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (code, text) in fields {
        body.push(*code);
        body.extend(text.as_bytes());
        body.push(0);
    }
    body.push(0);
    frame::write(kind, &body)
}

/// A message of `tag` with no body: `I`, `EmptyQueryResponse`; `n`,
/// `NoData`.
#[must_use]
pub fn bare(tag: u8) -> Vec<u8> {
    frame::write(tag, &[])
}

/// A `CopyInResponse` (`G`) or `CopyOutResponse` (`H`) of text and no
/// columns.
#[must_use]
pub fn copy(kind: u8) -> Vec<u8> {
    frame::write(kind, &[0, 0, 0])
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use super::{PORT, Reply, StandIn, bound};

    /// Verifies: a server whose connection never came fails the test that
    /// finishes it, never waits on past its bound.
    /// Technique: boundary values: a bound of none.
    /// Oracle: the harness's rule that a wait has its bound.
    #[test]
    #[should_panic(expected = "the server did not end within 0ns")]
    fn a_server_whose_client_never_came_fails_the_finish() {
        let server = StandIn::start(1, Box::new(|_| Reply::Close(Vec::new())));
        server.finish_within(Duration::ZERO);
    }

    /// Verifies: a server whose thread failed fails the test that
    /// finishes it, with the thread's own words.
    /// Technique: error guessing: a client that hangs up before its start.
    /// Oracle: the server's refusal of a client closed before its startup,
    /// resumed as it was raised.
    #[test]
    #[should_panic(expected = "the client closed before its startup")]
    fn a_server_whose_thread_failed_fails_the_finish_with_its_words() {
        let server = StandIn::start(1, Box::new(|_| Reply::Close(Vec::new())));
        drop(
            UnixStream::connect(server.directory().join(format!(".s.PGSQL.{PORT}")))
                .expect("connected"),
        );
        server.finish();
    }

    /// Verifies: a `Bind`'s values take their formats as the protocol
    /// counts them.
    /// Technique: equivalence partitioning: no format, one for every
    /// value, one each.
    /// Oracle: PostgreSQL's protocol, `Bind` (PostgreSQL 17's
    /// documentation, section 53.7): no format code is text for every
    /// value, one is every value's, and more are one a value; a length of
    /// -1 is a null.
    #[test]
    fn a_bind_s_values_take_their_formats_as_the_protocol_counts_them() {
        let values = [0, 2, 0, 0, 0, 1, b'a', 255, 255, 255, 255];
        let each = |formats: &[u8]| {
            let mut rest = formats.to_vec();
            rest.extend(values);
            bound(&rest)
        };
        let a = Some(b"a".to_vec());
        assert_eq!(each(&[0, 0]), vec![(0, a.clone()), (0, None)]);
        assert_eq!(each(&[0, 1, 0, 1]), vec![(1, a.clone()), (1, None)]);
        assert_eq!(each(&[0, 2, 0, 1, 0, 0]), vec![(1, a), (0, None)]);
    }
}
