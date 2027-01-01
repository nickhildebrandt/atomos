// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL 17 as Debian packages it, pinned and laid over the machine's
//! in namespaces of the test's own (decision 0077): the one server the
//! tests of the pooler and of `atomos-db` hold their SQL, their catalogue
//! and their errors to, and a connection to it over its socket.
//!
//! The server runs as root of a user namespace of its own would be refused
//! -- PostgreSQL will not run as root -- and so as a user of a second one
//! inside the first, which maps it to the first's root and so to the user
//! running the tests: its files are the test's, and its socket is one the
//! test connects to by its path.
//!
//! What the server says goes to a pipe a thread of the test's reads line by
//! line: the line that says it takes connections is the event its start
//! waits for, within one deadline ([`said_lines`]), and every line is kept
//! to say beside a failure.
//!
//! The connection is the test's own reading of PostgreSQL's protocol
//! through `atomos-pgwire`, the pooler's codec: what a test sends and what
//! the server answers, message by message, with nothing between them. It is
//! an oracle's, never a client a program of atomos's connects by
//! (D-20261223-0140: that client is Diesel's, on libpq).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use atomos_cryptography::tls::Uninterrupted;
use atomos_pgwire::backend::{self, Message};
use atomos_pgwire::frame;
use atomos_pgwire::frontend;
use atomos_pgwire::startup::{self, Startup, Version};
use tempfile::TempDir;

use crate::said_lines;
use crate::timeout::Timeout;

/// Where Debian's PostgreSQL 17 keeps its programs.
const PROGRAMS: &str = "/usr/lib/postgresql/17/bin";

/// The superuser `initdb` makes, whom the tests set a database up as.
pub const SUPERUSER: &str = "atomos";

/// The line the server says once it takes connections: its socket is bound
/// before that, and refuses a login meanwhile (`57P03`).
const READY: &str = "database system is ready to accept connections";

/// The fields of an error [`errors`] reads (PostgreSQL's protocol, "Error
/// and Notice Message Fields"): the SQLSTATE, the message, the schema, the
/// table, the column and the constraint.
const ERROR_FIELDS: [u8; 6] = *b"CMstcn";

/// One message, its type byte and its body.
pub type Said = (u8, Vec<u8>);

/// The settings a server reports when a connection logs in, each its name
/// and value.
pub type Reported = Vec<(Vec<u8>, Vec<u8>)>;

/// A PostgreSQL server of the test's own.
#[derive(Debug)]
pub struct Postgres {
    /// The namespaces' first process, the server under it.
    child: Child,
    /// The data directory.
    data: TempDir,
    /// The directory of its socket.
    socket: TempDir,
    /// Every line unshare, the shell and the server said, as they said it.
    said: Arc<Mutex<Vec<String>>>,
    /// The lines said, each handed over as it is said, for a test that
    /// waits for one ([`Postgres::hears`]).
    lines: Mutex<Receiver<String>>,
}

impl Drop for Postgres {
    /// A test that fails ends its server with it, as the test never reaches
    /// its [`Postgres::stop`]; a test that passes without stopping its
    /// server leaves it running, which the harness that ran it says. What
    /// the server and its namespaces said -- a connection the server closed
    /// reads the same from the client whatever ended it -- is in the
    /// messages of this kit's own failures, and in [`Postgres::logs`] for a
    /// test's assertion to name.
    fn drop(&mut self) {
        if std::thread::panicking() {
            drop(self.child.kill().and_then(|()| self.child.wait()));
        }
    }
}

impl Postgres {
    /// A server of the environment [`crate::oracle::ENVIRONMENT`] names,
    /// made by `initdb` and started, its commit timestamps kept, listening
    /// on its socket alone; ready once it says it takes connections.
    ///
    /// # Panics
    ///
    /// Where the environment lacks PostgreSQL, or the server does not say
    /// it takes connections within [`Timeout::Start`]: a test's own
    /// failure, said with what the server said.
    #[must_use]
    pub fn start() -> Postgres {
        let root = std::env::var_os(crate::oracle::ENVIRONMENT).map_or_default(PathBuf::from);
        Postgres::start_over(&root)
    }

    /// [`Postgres::start`], of the environment laid out at `root`.
    fn start_over(root: &Path) -> Postgres {
        for program in ["initdb", "postgres"] {
            let pinned = root.join(PROGRAMS.trim_start_matches('/')).join(program);
            assert!(
                pinned.is_file(),
                "{} is not in the pinned environment: name postgresql-17 in ci/oracles/packages, \
                 and run `cargo xtask oracle update`",
                pinned.display()
            );
        }
        let data = tempfile::Builder::new()
            .prefix("atomos-postgres-")
            .tempdir()
            .expect("a data directory under the system's temporary one");
        // PostgreSQL binds its socket by its path, and a socket's path is
        // cut at 107 bytes: the directory is under the system's temporary
        // one, whose paths are short.
        let socket = tempfile::Builder::new()
            .prefix("atomos-postgres-")
            .tempdir()
            .expect("a socket directory under the system's temporary one");
        let server = format!(
            "{PROGRAMS}/initdb -D \"$0\" -U {SUPERUSER} --auth=trust -E UTF8 --locale=C.UTF-8 \
             >\"$0.initdb\" 2>&1 || exit 1; \
             exec {PROGRAMS}/postgres -D \"$0\" -k \"$1\" -c listen_addresses= \
             -c track_commit_timestamp=on -c fsync=off -c max_connections=40"
        );
        let script = format!(
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; \
             exec unshare --user --map-user=1000 --map-group=1000 sh -c '{server}' \"$0\" \"$1\"",
            crate::oracle::laid_over_at(root)
        );
        // The server lives as long as the tests ask it, bounded by the
        // category of what a test starts; the namespaces end with it.
        let bound = (Timeout::Start.duration() * 3).as_secs().to_string();
        let mut child = crate::run::command("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "--net",
                "--ipc",
                "--pid",
                "--fork",
                "--kill-child",
                "--mount-proc",
                "timeout",
                &bound,
                "sh",
                "-c",
                &script,
            ])
            .arg(data.path().join("cluster"))
            .arg(socket.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .env("LC_ALL", "C.UTF-8")
            .spawn()
            .expect("unshare runs: util-linux's, which every Debian machine has");
        let output = child
            .stderr
            .take()
            .expect("unshare's standard error, a pipe");
        let said = Arc::new(Mutex::new(Vec::new()));
        let lines = heard(output, Arc::clone(&said));
        let until = Instant::now() + Timeout::Start.duration();
        let ready = said_lines::first_matching(&lines, |line| line.contains(READY), until);
        let server = Postgres {
            child,
            data,
            socket,
            said,
            lines: Mutex::new(lines),
        };
        assert!(
            ready.is_some(),
            "PostgreSQL did not say it takes connections within {:?}",
            Timeout::Start.duration()
        );
        server
    }

    /// Waits until the server says a line that holds `words`, said since it
    /// took connections -- the event a test's next step rests on, such as
    /// the postmaster's taking a request to shut down -- within
    /// [`Timeout::Answer`].
    ///
    /// # Panics
    ///
    /// Where it says no such line in time: a test's own failure.
    pub fn hears(&self, words: &str) {
        let lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        let until = Instant::now() + Timeout::Answer.duration();
        let heard = said_lines::first_matching(&lines, |line| line.contains(words), until);
        assert!(
            heard.is_some(),
            "PostgreSQL did not say {words:?} within {:?}; what it said:\n{}",
            Timeout::Answer.duration(),
            self.logs()
        );
    }

    /// What `initdb`, unshare and the server said.
    #[must_use]
    pub fn logs(&self) -> String {
        let initdb =
            std::fs::read_to_string(self.data.path().join("cluster.initdb")).unwrap_or_default();
        let said = self
            .said
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .join("\n");
        format!("{initdb}\n{said}")
    }

    /// The directory of the server's socket, which a client of libpq is
    /// handed as its `host` (PostgreSQL 17's documentation, section 32.1.2:
    /// a host that begins with a slash names the socket's directory).
    #[must_use]
    pub fn socket_directory(&self) -> &Path {
        self.socket.path()
    }

    /// The server's socket.
    fn path(&self) -> PathBuf {
        self.socket.path().join(".s.PGSQL.5432")
    }

    /// A connection logged in as `user` to `database`, and the settings the
    /// server reported.
    ///
    /// # Panics
    ///
    /// Where the server refuses the login.
    #[must_use]
    pub fn connect(&self, user: &str, database: &str) -> (Connection, Reported) {
        self.log_in(&Startup {
            version: Version::V3_0,
            parameters: vec![
                ("user".to_owned(), user.to_owned()),
                ("database".to_owned(), database.to_owned()),
            ],
        })
    }

    /// A connection logged in with `startup`, and the settings the server
    /// reported.
    ///
    /// # Panics
    ///
    /// Where the socket does not answer or the server refuses the login.
    #[must_use]
    pub fn log_in(&self, startup: &Startup) -> (Connection, Reported) {
        match self.try_log_in(startup) {
            Ok(logged_in) => logged_in,
            Err(refusal) => panic!(
                "{} could not log in to {}: {}; what the server said:\n{}",
                startup.parameter("user").unwrap_or_default(),
                startup.parameter("database").unwrap_or_default(),
                refusal.get(&b'M').map_or("", String::as_str),
                self.logs()
            ),
        }
    }

    /// A connection logged in with `startup` and the settings the server
    /// reported, or the fields of the error it refused the login with, as
    /// [`errors`] reads them.
    ///
    /// # Errors
    ///
    /// The refusal's fields, where the server refuses the login.
    ///
    /// # Panics
    ///
    /// Where the socket does not answer.
    pub fn try_log_in(
        &self,
        startup: &Startup,
    ) -> Result<(Connection, Reported), BTreeMap<u8, String>> {
        let stream = UnixStream::connect(self.path()).unwrap_or_else(|error| {
            panic!(
                "PostgreSQL's socket does not answer: {}; what the server said:\n{}",
                atomos_error::said(&error),
                self.logs()
            )
        });
        let mut connection = Connection::over(stream);
        connection.send(&startup::write(startup));
        // A refused login's error is fatal: the server closes the
        // connection after it, with no `ReadyForQuery`.
        let said = connection.until(b"ZE");
        if let Some(refusal) = errors(&said).into_iter().next() {
            return Err(refusal);
        }
        let reported = said
            .iter()
            .filter_map(|(tag, body)| match backend::read(*tag, body) {
                Ok(Message::ParameterStatus { name, value }) => {
                    Some((name.to_vec(), value.to_vec()))
                }
                _ => None,
            })
            .collect();
        Ok((connection, reported))
    }

    /// The server stopped, and its namespaces with it.
    ///
    /// # Panics
    ///
    /// Where unshare cannot be ended.
    pub fn stop(mut self) {
        // Killing unshare, which was told to kill its child with it, ends
        // the namespaces and the server in them.
        self.child.kill().expect("unshare is killed");
        self.child.wait().expect("unshare ends");
    }
}

/// The lines `output` says, each kept in `kept` and handed over the
/// channel answered, read by a thread of their own until the server's end
/// closes the pipe. A line nobody waits for any more is kept all the same,
/// so that the pipe is read to its end and the server never waits on it.
fn heard(output: impl Read + Send + 'static, kept: Arc<Mutex<Vec<String>>>) -> Receiver<String> {
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            kept.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line.clone());
            // A start that has had its line has dropped its end of the
            // channel: what follows is kept alone.
            let _waited = lines.send(line);
        }
    });
    said
}

/// A connection to the server, the test its client.
#[derive(Debug)]
pub struct Connection {
    /// The socket.
    stream: Uninterrupted<UnixStream>,
    /// Bytes read that do not yet make a whole message.
    inbound: Vec<u8>,
}

impl Connection {
    /// A connection over `stream`, every read of it bounded by
    /// [`Timeout::Answer`].
    fn over(stream: UnixStream) -> Connection {
        Connection {
            stream: Uninterrupted::new(stream, Timeout::Answer.duration()),
            inbound: Vec::new(),
        }
    }

    /// Bytes written whole.
    ///
    /// # Panics
    ///
    /// Where the socket refuses them.
    pub fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("written to PostgreSQL");
    }

    /// Whatever the server sends next, at least one byte of it.
    ///
    /// # Panics
    ///
    /// Where the server closed the connection or said nothing in time.
    pub fn receive(&mut self) -> Vec<u8> {
        let mut chunk = [0; 16 * 1024];
        let read = self.stream.read(&mut chunk).expect("read from PostgreSQL");
        assert!(read > 0, "PostgreSQL closed the connection");
        chunk[..read].to_vec()
    }

    /// Whatever the server sends next; `None` once it closed the
    /// connection.
    pub fn try_receive(&mut self) -> Option<Vec<u8>> {
        let mut chunk = [0; 16 * 1024];
        match self.stream.read(&mut chunk) {
            Ok(0) | Err(_) => None,
            Ok(read) => Some(chunk[..read].to_vec()),
        }
    }

    /// The messages the server sends up to its next `ReadyForQuery`.
    ///
    /// # Panics
    ///
    /// Where the server's bytes do not frame as messages.
    pub fn until_ready(&mut self) -> Vec<Said> {
        self.until(b"Z")
    }

    /// The messages the server sends up to the next one of a type of
    /// `last`, that one with them.
    fn until(&mut self, last: &[u8]) -> Vec<Said> {
        let mut said = Vec::new();
        loop {
            while let frame::Next::Whole(frame) =
                frame::next(&self.inbound, frame::LONGEST).expect("PostgreSQL's messages frame")
            {
                let size = frame.size();
                said.push((frame.tag, frame.body.to_vec()));
                self.inbound.drain(..size);
                if said.last().is_some_and(|(tag, _)| last.contains(tag)) {
                    return said;
                }
            }
            let more = self.receive();
            self.inbound.extend(more);
        }
    }

    /// A simple query's messages.
    pub fn query(&mut self, sql: &str) -> Vec<Said> {
        self.send(&frontend::write_query(sql.as_bytes()));
        self.until_ready()
    }

    /// A query with one text parameter, through the extended protocol.
    pub fn query_with(&mut self, sql: &str, parameter: &str) -> Vec<Said> {
        self.query_values(sql, &[Some(parameter.as_bytes())], Format::Text)
    }

    /// A query through the extended protocol with `values` as its
    /// parameters, `None` a null, every parameter and every column of the
    /// answer in `format`: in [`Format::Binary`], each value as its type's
    /// own receive and send functions read and write it.
    ///
    /// # Panics
    ///
    /// Where there are more values than a `Bind` counts, or one longer than
    /// it can say.
    pub fn query_values(
        &mut self,
        sql: &str,
        values: &[Option<&[u8]>],
        format: Format,
    ) -> Vec<Said> {
        let code = format.code().to_be_bytes();
        let count = u16::try_from(values.len()).expect("no more values than a Bind counts");
        let mut rest = vec![0, 1];
        rest.extend(code);
        rest.extend(count.to_be_bytes());
        for value in values {
            match value {
                None => rest.extend((-1_i32).to_be_bytes()),
                Some(bytes) => {
                    let length = u32::try_from(bytes.len()).expect("a value a Bind can say");
                    rest.extend(length.to_be_bytes());
                    rest.extend(*bytes);
                }
            }
        }
        rest.extend([0, 1]);
        rest.extend(code);
        let mut bytes = frontend::write_parse(b"", sql.as_bytes(), &[]);
        bytes.extend(frontend::write_bind(b"", b"", &rest));
        bytes.extend(frontend::write_execute(b"", 0));
        bytes.extend(frontend::write_sync());
        self.send(&bytes);
        self.until_ready()
    }
}

/// How a value travels in the extended protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// As its type's text.
    Text,
    /// As its type's binary form.
    Binary,
}

impl Format {
    /// The format's code in a `Bind`.
    fn code(self) -> u16 {
        match self {
            Format::Text => 0,
            Format::Binary => 1,
        }
    }
}

/// The rows of `said`, each value as it came.
#[must_use]
pub fn rows(said: &[Said]) -> Vec<Vec<Option<Vec<u8>>>> {
    said.iter()
        .filter(|(tag, _)| *tag == b'D')
        .map(|(tag, body)| match backend::read(*tag, body) {
            Ok(Message::DataRow { values }) => values
                .iter()
                .map(|value| value.map(<[u8]>::to_vec))
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

/// The fields of each error in `said`, each by its code: `C` its SQLSTATE,
/// `M` its message, `t` its table's name and `n` a violated constraint's.
#[must_use]
pub fn errors(said: &[Said]) -> Vec<BTreeMap<u8, String>> {
    fields(said, b'E')
}

/// The fields of each notice in `said`, by their codes as [`errors`] reads
/// an error's: what the server says without ending a statement, or as it
/// ends a session it was told to quit (`57P02`, a warning).
#[must_use]
pub fn notices(said: &[Said]) -> Vec<BTreeMap<u8, String>> {
    fields(said, b'N')
}

/// The fields of each message of the type `kind` in `said`, an error or a
/// notice.
fn fields(said: &[Said], kind: u8) -> Vec<BTreeMap<u8, String>> {
    said.iter()
        .filter(|(tag, _)| *tag == kind)
        .map(|(tag, body)| match backend::read(*tag, body) {
            Ok(Message::ErrorResponse(fields) | Message::NoticeResponse(fields)) => ERROR_FIELDS
                .into_iter()
                .filter_map(|code| {
                    let value = fields.get(code)?;
                    Some((code, String::from_utf8_lossy(value).into_owned()))
                })
                .collect(),
            _ => BTreeMap::new(),
        })
        .collect()
}

/// The notifications in `said`, each its channel and payload.
#[must_use]
pub fn notifications(said: &[Said]) -> Vec<(String, String)> {
    said.iter()
        .filter(|(tag, _)| *tag == b'A')
        .map(|(tag, body)| match backend::read(*tag, body) {
            Ok(Message::NotificationResponse {
                channel, payload, ..
            }) => (
                String::from_utf8_lossy(channel).into_owned(),
                String::from_utf8_lossy(payload).into_owned(),
            ),
            _ => (String::new(), String::new()),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    //! The harness held to PostgreSQL's protocol and to its start: the
    //! connection against a server the test plays message by message, and
    //! the start against an environment of the test's own whose server says
    //! what PostgreSQL says, or does not.

    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::panic::AssertUnwindSafe;
    use std::path::Path;
    use std::sync::{Arc, Mutex, mpsc};

    use atomos_pgwire::backend::{self, Severity, Status};
    use atomos_pgwire::frame;

    use super::{
        Connection, Format, Postgres, READY, SUPERUSER, errors, notices, notifications, rows,
    };

    /// A message the server sends: its type, its length and its body.
    fn message(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![tag];
        bytes.extend(u32::try_from(body.len() + 4).expect("short").to_be_bytes());
        bytes.extend(body);
        bytes
    }

    /// A `DataRow` of `values`, `None` a null.
    fn data_row(values: &[Option<&[u8]>]) -> Vec<u8> {
        let mut body = u16::try_from(values.len())
            .expect("few")
            .to_be_bytes()
            .to_vec();
        for value in values {
            match value {
                None => body.extend((-1_i32).to_be_bytes()),
                Some(bytes) => {
                    body.extend(u32::try_from(bytes.len()).expect("short").to_be_bytes());
                    body.extend(*bytes);
                }
            }
        }
        message(b'D', &body)
    }

    /// A `NotificationResponse` of `channel` and `payload`.
    fn notification(channel: &str, payload: &str) -> Vec<u8> {
        let mut body = 7_u32.to_be_bytes().to_vec();
        for text in [channel, payload] {
            body.extend(text.as_bytes());
            body.push(0);
        }
        message(b'A', &body)
    }

    /// The messages one write of a client holds.
    fn sent(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut rest = bytes;
        let mut said = Vec::new();
        while let frame::Next::Whole(frame) = frame::next(rest, frame::LONGEST).expect("frames") {
            said.push((frame.tag, frame.body.to_vec()));
            rest = &rest[frame.size()..];
        }
        said
    }

    /// Reads what the client sent until `count` messages came whole.
    fn read_messages(stream: &mut UnixStream, count: usize) -> Vec<(u8, Vec<u8>)> {
        let mut bytes = Vec::new();
        loop {
            let said = sent(&bytes);
            if said.len() >= count {
                return said;
            }
            let mut chunk = [0; 4096];
            let read = stream.read(&mut chunk).expect("the client's bytes");
            bytes.extend(&chunk[..read]);
        }
    }

    /// Verifies: the oracle reads every message PostgreSQL answers a query
    /// with up to its `ReadyForQuery`, however the bytes come.
    /// Technique: partition -- a row, a null, an error with its fields, a
    /// notification -- the answer split across writes.
    /// Oracle: PostgreSQL's protocol, "Message Formats".
    #[test]
    fn a_query_s_answer_is_read_whole_to_its_ready_for_query() {
        let (client, mut server) = UnixStream::pair().expect("a pair");
        let mut connection = Connection::over(client);
        let mut answer = data_row(&[Some(b"1"), None]);
        answer.extend(notification("atomos_catalogue", "app"));
        let mut error = b"SERROR\0C23505\0Mduplicate\0ttable\0nconstraint\0".to_vec();
        error.push(0);
        answer.extend(message(b'E', &error));
        answer.extend(backend::write_ready_for_query(Status::Idle));
        let (first, second) = answer.split_at(3);
        server.write_all(first).expect("written");
        let player = std::thread::spawn({
            let second = second.to_vec();
            move || {
                let asked = read_messages(&mut server, 1);
                server.write_all(&second).expect("written");
                (asked, server)
            }
        });
        let said = connection.query("SELECT 1");
        let (asked, _server) = player.join().expect("the server's thread");
        assert_eq!(asked, vec![(b'Q', b"SELECT 1\0".to_vec())]);
        assert_eq!(rows(&said), vec![vec![Some(b"1".to_vec()), None]]);
        assert_eq!(
            notifications(&said),
            vec![("atomos_catalogue".to_owned(), "app".to_owned())]
        );
        let fields = &errors(&said)[0];
        assert_eq!(fields[&b'C'], "23505");
        assert_eq!(fields[&b't'], "table");
        assert_eq!(fields[&b'n'], "constraint");
        assert!(!fields.contains_key(&b'c'));
        assert!(notices(&said).is_empty(), "an error is no notice");
    }

    /// Verifies: a notice's fields are read as an error's are, and an
    /// error is no notice.
    /// Technique: partition: a warning the server quits a session with, and
    /// an error beside it.
    /// Oracle: PostgreSQL's protocol, `NoticeResponse` ("Error and Notice
    /// Message Fields").
    #[test]
    fn a_notice_s_fields_are_read_as_an_error_s() {
        let mut warning = b"SWARNING\0C57P02\0Mterminating connection\0".to_vec();
        warning.push(0);
        let said = vec![(b'N', warning), (b'E', b"SERROR\0C23505\0\0".to_vec())];
        let read = notices(&said);
        assert_eq!(read.len(), 1);
        assert_eq!(read[0][&b'C'], "57P02");
        assert_eq!(read[0][&b'M'], "terminating connection");
        assert_eq!(errors(&said)[0][&b'C'], "23505");
    }

    /// Verifies: a message of a kind's tag whose body does not read as
    /// that kind is no row, no error's fields and no notification.
    /// Technique: partition: a body cut short, for each of the three.
    /// Oracle: PostgreSQL's protocol, "Message Formats".
    #[test]
    fn a_message_whose_body_does_not_read_is_none_of_its_kind() {
        let cut = [(b'D', vec![0]), (b'E', vec![b'C']), (b'A', vec![0])];
        let said: Vec<(u8, Vec<u8>)> = cut.to_vec();
        assert_eq!(rows(&said[..1]), vec![Vec::new()]);
        assert_eq!(errors(&said[1..2]), vec![std::collections::BTreeMap::new()]);
        assert_eq!(
            notifications(&said[2..]),
            vec![(String::new(), String::new())]
        );
    }

    /// Verifies: a query through the extended protocol binds each value in
    /// the format asked, a null as -1, and asks its columns in it.
    /// Technique: partition over the two formats and a null.
    /// Oracle: PostgreSQL's protocol, `Bind`.
    #[test]
    fn values_are_bound_in_the_format_asked_and_a_null_as_minus_one() {
        for (format, code) in [(Format::Text, 0_u8), (Format::Binary, 1)] {
            let (client, mut server) = UnixStream::pair().expect("a pair");
            let mut connection = Connection::over(client);
            let player = std::thread::spawn(move || {
                let asked = read_messages(&mut server, 4);
                server
                    .write_all(&backend::write_ready_for_query(Status::Idle))
                    .expect("written");
                asked
            });
            let said = match format {
                Format::Text => connection.query_with("SELECT $1", "x"),
                Format::Binary => {
                    connection.query_values("SELECT $1, $2", &[Some(b"x"), None], format)
                }
            };
            let asked = player.join().expect("the server's thread");
            assert_eq!(said.len(), 1);
            let tags: Vec<u8> = asked.iter().map(|(tag, _)| *tag).collect();
            assert_eq!(tags, b"PBES");
            let mut bind = vec![0, 0, 0, 1, 0, code];
            match format {
                Format::Text => bind.extend([0, 1, 0, 0, 0, 1, b'x']),
                Format::Binary => bind.extend([0, 2, 0, 0, 0, 1, b'x', 255, 255, 255, 255]),
            }
            bind.extend([0, 1, 0, code]);
            assert_eq!(asked[1].1, bind);
        }
    }

    /// Verifies: what a server sends after its last answer is read, and a
    /// server that closed reads as gone, never as an answer.
    /// Technique: state transition: open, then closed.
    /// Oracle: the socket's end of file, `read(2)`.
    #[test]
    fn a_server_that_closed_reads_as_gone() {
        let (client, mut server) = UnixStream::pair().expect("a pair");
        let mut connection = Connection::over(client);
        server.write_all(b"late").expect("written");
        assert_eq!(connection.try_receive(), Some(b"late".to_vec()));
        drop(server);
        assert_eq!(connection.try_receive(), None);
        let refused = std::panic::catch_unwind(AssertUnwindSafe(move || connection.receive()));
        assert!(refused.is_err(), "a closed connection is no answer");
    }

    /// A server of the test's own, its socket in a directory the test
    /// listens in, its process one that waits: what a [`Postgres`] holds
    /// once started, without PostgreSQL.
    fn played() -> (Postgres, UnixListener) {
        let socket = tempfile::tempdir().expect("a directory");
        let listener = UnixListener::bind(socket.path().join(".s.PGSQL.5432")).expect("bound");
        let child = crate::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs");
        let server = Postgres {
            child,
            data: tempfile::tempdir().expect("a directory"),
            socket,
            said: Arc::new(Mutex::new(vec!["a line".to_owned()])),
            lines: Mutex::new(mpsc::channel().1),
        };
        (server, listener)
    }

    /// Verifies: the directory a client of libpq is handed as its `host` is
    /// the one that holds the socket the server listens on.
    /// Technique: a worked example: the played server's directory.
    /// Oracle: PostgreSQL 17's documentation, section 32.1.2: a host that
    /// begins with a slash names the directory of the socket
    /// `.s.PGSQL.<port>`.
    #[test]
    fn a_server_s_socket_directory_holds_the_socket_it_listens_on() {
        let (server, _listener) = played();
        let directory = server.socket_directory();
        assert!(directory.is_absolute(), "{}", directory.display());
        assert_eq!(directory.join(".s.PGSQL.5432"), server.path());
        assert!(
            directory.join(".s.PGSQL.5432").exists(),
            "{}",
            directory.display()
        );
    }

    /// Verifies: a login sends the startup message, keeps the settings the
    /// server reports and refuses a login the server refused, naming who.
    /// Technique: partition: a login taken, a login refused.
    /// Oracle: PostgreSQL's protocol, "Start-up".
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_login_keeps_the_settings_reported_and_a_refused_one_is_said() {
        let (server, listener) = played();
        let player = std::thread::spawn(move || {
            let (mut taken, _) = listener.accept().expect("a login");
            let mut length = [0; 4];
            taken.read_exact(&mut length).expect("its length");
            let mut rest =
                vec![0; usize::try_from(u32::from_be_bytes(length)).expect("a size") - 4];
            taken.read_exact(&mut rest).expect("its startup");
            let mut answer = backend::write_authentication_ok();
            answer.extend(backend::write_parameter_status(b"server_version", b"17"));
            answer.extend(backend::write_ready_for_query(Status::Idle));
            taken.write_all(&answer).expect("written");
            let (mut refused, _) = listener.accept().expect("a second login");
            refused.read_exact(&mut length).expect("its length");
            let mut rest =
                vec![0; usize::try_from(u32::from_be_bytes(length)).expect("a size") - 4];
            refused.read_exact(&mut rest).expect("its startup");
            let answer = backend::write_error(Severity::Fatal, "28000", "no such role");
            refused.write_all(&answer).expect("written");
            (taken, refused)
        });
        let (_connection, reported) = server.connect(SUPERUSER, "postgres");
        assert_eq!(reported, vec![(b"server_version".to_vec(), b"17".to_vec())]);
        let refused =
            std::panic::catch_unwind(AssertUnwindSafe(|| server.connect("nobody", "app")));
        let said = *refused
            .expect_err("refused")
            .downcast::<String>()
            .expect("said");
        assert_eq!(
            said,
            format!(
                "nobody could not log in to app: no such role; what the server said:\n{}",
                server.logs()
            )
        );
        let _sockets = player.join().expect("the server's thread");
        assert!(server.logs().ends_with("\na line"));
        server.stop();
    }

    /// Verifies: a server a failing test held says what it said as the test
    /// unwinds, and ends with it.
    /// Technique: state transition: dropped while panicking.
    /// Oracle: the harness's rule that a failure says the server's lines;
    /// the kernel's `/proc`, which holds a process until it is reaped.
    #[test]
    fn a_failing_test_s_server_says_what_it_said_and_ends() {
        let (server, _listener) = played();
        let process = Path::new("/proc").join(server.child.id().to_string());
        assert!(process.exists(), "the server runs");
        let unwound = std::panic::catch_unwind(AssertUnwindSafe(move || {
            let _held = server;
            panic!("the test failed");
        }));
        assert!(unwound.is_err());
        assert!(!process.exists(), "the server ended with the test");
    }

    /// Verifies: a test that waits for a line the server never says fails,
    /// never waits on.
    /// Technique: partition: the server's output ended before the line.
    /// Oracle: the harness's rule that a wait has its bound.
    #[test]
    #[should_panic(expected = "PostgreSQL did not say \"never\"")]
    fn a_line_never_said_fails_the_test_that_waits_for_it() {
        let (server, _listener) = played();
        server.hears("never");
    }

    /// An environment of the test's own whose `initdb` succeeds and whose
    /// `postgres` runs `postgres`, a script, as its server; its packages
    /// make no account or group, so its [`crate::oracle::ACCOUNTS`] are
    /// empty.
    fn environment(postgres: &str) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory");
        let programs = root.path().join("usr/lib/postgresql/17/bin");
        std::fs::create_dir_all(&programs).expect("made");
        std::fs::create_dir(root.path().join("etc")).expect("made");
        let accounts = root.path().join(crate::oracle::ACCOUNTS);
        std::fs::create_dir(&accounts).expect("made");
        for file in ["passwd", "group"] {
            std::fs::write(accounts.join(file), "").expect("written");
        }
        for (name, script) in [("initdb", "exit 0"), ("postgres", postgres)] {
            crate::executable::write(programs.join(name), format!("#!/bin/sh\n{script}\n"), 0o755);
        }
        root
    }

    /// Verifies: a start waits for the line that says the server takes
    /// connections, run over the environment laid over the machine's, and
    /// stops the server and its namespaces.
    /// Technique: state transition: started, ready, stopped.
    /// Oracle: PostgreSQL's ready line, as its postmaster says it.
    #[test]
    fn a_start_waits_for_the_server_s_ready_line() {
        let root = environment(&format!(
            "echo \"LOG:  starting\" >&2; echo \"LOG:  {READY}\" >&2; \
             echo \"LOG:  received smart shutdown request\" >&2; exec sleep 60"
        ));
        let server = Postgres::start_over(root.path());
        assert!(server.logs().contains(READY), "{}", server.logs());
        assert!(server.logs().contains("LOG:  starting"));
        server.hears("received smart shutdown request");
        server.stop();
    }

    /// Verifies: a server that ends before it takes connections fails the
    /// start, never a test later.
    /// Technique: partition: the server ends without its ready line.
    /// Oracle: the harness's rule that a start is proven by the ready line.
    #[test]
    #[should_panic(expected = "PostgreSQL did not say it takes connections")]
    fn a_server_that_ends_unready_fails_the_start() {
        let root = environment("echo \"FATAL:  no\" >&2; exit 1");
        let _server = Postgres::start_over(root.path());
    }

    /// Verifies: the server started is the one of the environment the
    /// variable names: where it names none that holds PostgreSQL, the
    /// start says how one is laid out, and where it does, the server says
    /// it takes connections.
    /// Technique: partition over whether the run laid one out.
    /// Oracle: decision 0077: oracles from the pinned environment alone.
    #[test]
    fn the_server_started_is_the_named_environment_s() {
        match std::panic::catch_unwind(Postgres::start) {
            Ok(server) => {
                assert!(server.logs().contains(READY), "{}", server.logs());
                server.stop();
            }
            Err(said) => {
                let said = said.downcast::<String>().expect("said");
                assert!(said.contains("is not in the pinned environment"), "{said}");
            }
        }
    }

    /// Verifies: an environment without PostgreSQL says how one is laid
    /// out.
    /// Technique: partition: no programs.
    /// Oracle: the message names the package and the command.
    #[test]
    #[should_panic(expected = "name postgresql-17 in ci/oracles/packages")]
    fn an_environment_without_postgresql_says_how_to_lay_one_out() {
        let root = tempfile::tempdir().expect("a directory");
        let _server = Postgres::start_over(Path::new(root.path()));
    }
}
