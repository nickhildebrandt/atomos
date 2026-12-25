// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL 17 as Debian packages it, pinned and laid over the machine's
//! in namespaces of the test's own (decision 0077), and the engine run
//! against it over its socket: what the oracle tests hold the pooler's
//! queries, its replay and its reading back to.
//!
//! The server runs as root of a user namespace of its own would be refused
//! -- PostgreSQL will not run as root -- and so as a user of a second one
//! inside the first, which maps it to the first's root and so to the user
//! running the tests: its files are the test's, and its socket is one the
//! test connects to by its path.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::Instant;

use atomos_cryptography::tls::Uninterrupted;
use atomos_error::said;
use atomos_pgwire::backend::{self, Message};
use atomos_pgwire::frame;
use atomos_pgwire::frontend;
use atomos_pgwire::startup::{self, CancelKey, Startup, Version};
use atomos_pooler::engine::{Action, Engine, Limits, PoolKey, ServerId, SessionId};
use atomos_testkit::timeout::Timeout;
use tempfile::TempDir;

use super::{Said, messages, pool};

/// Where Debian's PostgreSQL 17 keeps its programs.
const PROGRAMS: &str = "/usr/lib/postgresql/17/bin";

/// The superuser `initdb` makes, whom the tests set the database up as.
pub(crate) const SUPERUSER: &str = "atomos";

/// The settings a server reports when a connection logs in, each its name
/// and value.
pub(crate) type Reported = Vec<(Vec<u8>, Vec<u8>)>;

/// A PostgreSQL server of the test's own.
#[derive(Debug)]
pub(crate) struct Postgres {
    /// The namespaces' first process, the server under it.
    child: Child,
    /// The data directory.
    data: TempDir,
    /// The directory of its socket.
    socket: TempDir,
    /// The thread that keeps what the server writes, joined once the
    /// server ended and its output closed.
    reader: Option<JoinHandle<()>>,
    /// Each line the server writes, told as the thread keeps it.
    told: Mutex<Receiver<String>>,
}

impl Drop for Postgres {
    /// A test that fails says what the server and its namespaces said:
    /// a connection the server closed reads the same from the client
    /// whatever ended it. The server ends with it, where the test did not
    /// stop it, and the thread that kept its output is joined before its
    /// directory goes.
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("what the server said:\n{}", self.logs());
        }
        // A server the test stopped has ended already; what is left to
        // say of one that did not end is said by the test's failure.
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

impl Postgres {
    /// A server made by `initdb` and started, its commit timestamps kept,
    /// listening on its socket alone; ready once its socket answers.
    pub(crate) fn start() -> Postgres {
        let root =
            std::env::var_os(atomos_testkit::oracle::ENVIRONMENT).map_or_default(PathBuf::from);
        for program in ["initdb", "postgres"] {
            let pinned = root.join(PROGRAMS.trim_start_matches('/')).join(program);
            assert!(
                pinned.is_file(),
                "{} is not in the pinned environment: name postgresql-17 in ci/oracles/packages, \
                 and run `cargo xtask oracles pin`",
                pinned.display()
            );
        }
        let data = tempfile::Builder::new()
            .prefix("postgres-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap_or_else(|error| panic!("a data directory: {}", said(&error)));
        // PostgreSQL binds its socket by its path, and a socket's path is
        // cut at 107 bytes: the directory is under the system's temporary
        // one, whose paths are short, not under the target directory.
        let socket = tempfile::Builder::new()
            .prefix("atomos-pooler-")
            .tempdir()
            .unwrap_or_else(|error| panic!("a socket directory: {}", said(&error)));
        let server = format!(
            "{PROGRAMS}/initdb -D \"$0\" -U {SUPERUSER} --auth=trust -E UTF8 --locale=C.UTF-8 \
             >\"$0.initdb\" 2>&1 || exit 1; \
             exec {PROGRAMS}/postgres -D \"$0\" -k \"$1\" -c listen_addresses= \
             -c track_commit_timestamp=on -c fsync=off -c max_connections=20 \
             -c log_disconnections=on 2>&1"
        );
        let script = format!(
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; \
             exec unshare --user --map-user=1000 --map-group=1000 sh -c '{server}' \"$0\" \"$1\"",
            atomos_testkit::oracle::laid_over()
        );
        // The server lives as long as the tests ask it, bounded by the
        // category of what a test starts; the namespaces end with it.
        let bound = (Timeout::Start.duration() * 3).as_secs().to_string();
        // What unshare and the shell say, kept beside the server's own log:
        // a server that ends before initdb wrote a word says why there.
        let said_aside = std::fs::File::create(data.path().join("cluster.unshare"))
            .unwrap_or_else(|error| panic!("unshare's log: {}", said(&error)));
        let mut child = atomos_testkit::run::command("unshare")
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
            .stdout(Stdio::piped())
            .stderr(said_aside)
            .env("LC_ALL", "C.UTF-8")
            .spawn()
            .unwrap_or_else(|error| {
                panic!(
                    "unshare runs: util-linux's, which every Debian machine has: {}",
                    said(&error)
                )
            });
        let (reader, told) = Self::kept(&mut child, data.path().join("cluster.log"));
        let server = Postgres {
            child,
            data,
            socket,
            reader: Some(reader),
            told: Mutex::new(told),
        };
        server.ready();
        server
    }

    /// What the server writes on its output, kept line by line at `log` as
    /// it writes it, for as long as it writes -- a pipe nobody read would
    /// stop it -- and each line told on the channel this returns, with the
    /// thread that keeps them.
    fn kept(child: &mut Child, log: PathBuf) -> (JoinHandle<()>, Receiver<String>) {
        let output = child.stdout.take().expect("the server's output");
        let mut kept = std::fs::File::create(log)
            .unwrap_or_else(|error| panic!("the server's log: {}", said(&error)));
        let (tell, told) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut output = BufReader::new(output);
            let mut line = Vec::new();
            while output
                .read_until(b'\n', &mut line)
                .is_ok_and(|read| read > 0)
            {
                let _ = kept.write_all(&line);
                // A test past the server's start no longer listens.
                let _ = tell.send(String::from_utf8_lossy(&line).into_owned());
                line.clear();
            }
        });
        (reader, told)
    }

    /// Waits for the server to say it takes connections, a line of its
    /// output told as it writes it, within the category of what a test
    /// starts: its socket is bound before it has started up, and refuses a
    /// login meanwhile (`57P03`).
    fn ready(&self) {
        let said = self.told.lock().expect("the server's lines");
        let deadline = Instant::now() + Timeout::Start.duration();
        loop {
            // Lines that keep coming end the wait at its bound all the same.
            let left = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_else(|| {
                    panic!(
                        "PostgreSQL did not listen within {:?}: {}",
                        Timeout::Start.duration(),
                        self.logs()
                    )
                });
            match said.recv_timeout(left) {
                Ok(line) if line.contains("database system is ready to accept connections") => {
                    return;
                }
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => panic!(
                    "PostgreSQL did not listen within {:?}: {}",
                    Timeout::Start.duration(),
                    self.logs()
                ),
                // Its output closed: the server and its namespaces ended.
                Err(RecvTimeoutError::Disconnected) => {
                    panic!("PostgreSQL ended before it listened: {}", self.logs())
                }
            }
        }
    }

    /// Whether the backend `process` said `line` before it ended: its
    /// lines told as the server writes them, up to the one
    /// `log_disconnections` has it write as it ends -- after all it wrote,
    /// so that the wait ends at that event and not at a moment -- within
    /// the category of an answer. The log file is no witness: the thread
    /// that keeps it may not have written the line yet.
    pub(crate) fn said_before_its_end(&self, process: &str, line: &str) -> bool {
        let said = self.told.lock().expect("the server's lines");
        let wanted = format!("[{process}] {line}");
        let ended = format!("[{process}] LOG:  disconnection: ");
        let deadline = Instant::now() + Timeout::Answer.duration();
        let mut heard = false;
        loop {
            let next = deadline
                .checked_duration_since(Instant::now())
                .and_then(|left| said.recv_timeout(left).ok())
                .unwrap_or_else(|| {
                    panic!(
                        "backend {process} did not end within {:?}: {}",
                        Timeout::Answer.duration(),
                        self.logs()
                    )
                });
            heard |= next.contains(&wanted);
            if next.contains(&ended) {
                return heard;
            }
        }
    }

    /// What unshare, `initdb` and the server wrote.
    pub(crate) fn logs(&self) -> String {
        let cluster = self.data.path().join("cluster");
        ["unshare", "initdb", "log"]
            .iter()
            .map(|kind| std::fs::read_to_string(cluster.with_extension(kind)).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The server's socket.
    fn path(&self) -> PathBuf {
        self.socket.path().join(".s.PGSQL.5432")
    }

    /// A connection logged in as `user` to `database`, and the settings the
    /// server reported.
    pub(crate) fn connect(&self, user: &str, database: &str) -> (Connection, Reported) {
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
    pub(crate) fn log_in(&self, startup: &Startup) -> (Connection, Reported) {
        let user = startup.parameter("user").unwrap_or_default();
        let database = startup.parameter("database").unwrap_or_default();
        let stream = UnixStream::connect(self.path()).unwrap_or_else(|error| {
            panic!("PostgreSQL's socket: {}: {}", said(&error), self.logs())
        });
        let mut connection = Connection {
            stream: Uninterrupted::new(stream, Timeout::Answer.duration()),
            inbound: Vec::new(),
        };
        connection.send(&startup::write(startup));
        let mut reported = Vec::new();
        for (tag, body) in connection.until_ready() {
            match backend::read(tag, &body) {
                Ok(Message::ParameterStatus { name, value }) => {
                    reported.push((name.to_vec(), value.to_vec()));
                }
                Ok(Message::ErrorResponse(fields)) => panic!(
                    "{user} could not log in to {database}: {}",
                    String::from_utf8_lossy(fields.get(b'M').unwrap_or_default())
                ),
                _ => {}
            }
        }
        (connection, reported)
    }

    /// The server stopped, and its namespaces with it.
    pub(crate) fn stop(mut self) {
        // Killing unshare, which was told to kill its child with it, ends
        // the namespaces and the server in them.
        self.child
            .kill()
            .unwrap_or_else(|error| panic!("unshare is killed: {}", said(&error)));
        self.child
            .wait()
            .unwrap_or_else(|error| panic!("unshare ends: {}", said(&error)));
    }
}

/// A connection to the server, the test its client.
#[derive(Debug)]
pub(crate) struct Connection {
    /// The socket.
    stream: Uninterrupted<UnixStream>,
    /// Bytes read that do not yet make a whole message.
    inbound: Vec<u8>,
}

impl Connection {
    /// Bytes written whole.
    pub(crate) fn send(&mut self, bytes: &[u8]) {
        self.stream
            .write_all(bytes)
            .unwrap_or_else(|error| panic!("written to PostgreSQL: {}", said(&error)));
    }

    /// Whatever the server sends next, at least one byte of it.
    pub(crate) fn receive(&mut self) -> Vec<u8> {
        let mut chunk = [0; 16 * 1024];
        let read = self
            .stream
            .read(&mut chunk)
            .unwrap_or_else(|error| panic!("read from PostgreSQL: {}", said(&error)));
        assert!(read > 0, "PostgreSQL closed the connection");
        chunk[..read].to_vec()
    }

    /// Whatever the server sends next; `None` once it closed the
    /// connection.
    pub(crate) fn try_receive(&mut self) -> Option<Vec<u8>> {
        let mut chunk = [0; 16 * 1024];
        match self.stream.read(&mut chunk) {
            Ok(0) | Err(_) => None,
            Ok(read) => Some(chunk[..read].to_vec()),
        }
    }

    /// The messages the server sends up to its next `ReadyForQuery`.
    pub(crate) fn until_ready(&mut self) -> Vec<Said> {
        let mut said = Vec::new();
        loop {
            while let frame::Next::Whole(frame) =
                frame::next(&self.inbound, frame::LONGEST).unwrap()
            {
                let size = frame.size();
                said.push((frame.tag, frame.body.to_vec()));
                self.inbound.drain(..size);
                if said.last().is_some_and(|(tag, _)| *tag == b'Z') {
                    return said;
                }
            }
            let more = self.receive();
            self.inbound.extend(more);
        }
    }

    /// A simple query's messages.
    pub(crate) fn query(&mut self, sql: &str) -> Vec<Said> {
        self.send(&frontend::write_query(sql.as_bytes()));
        self.until_ready()
    }

    /// A query with one text parameter, through the extended protocol.
    pub(crate) fn query_with(&mut self, sql: &str, parameter: &str) -> Vec<Said> {
        let mut bytes = frontend::write_parse(b"", sql.as_bytes(), &[]);
        let mut rest = vec![0, 0, 0, 1];
        rest.extend(u32::try_from(parameter.len()).unwrap().to_be_bytes());
        rest.extend(parameter.as_bytes());
        rest.extend([0, 0]);
        bytes.extend(frontend::write_bind(b"", b"", &rest));
        bytes.extend(frontend::write_execute(b"", 0));
        bytes.extend(frontend::write_sync());
        self.send(&bytes);
        self.until_ready()
    }
}

/// The rows of `said`, each value as it came.
pub(crate) fn rows(said: &[Said]) -> Vec<Vec<Option<Vec<u8>>>> {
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

/// The engine between its clients and connections to a real server: one
/// connection, so that every session shares it.
#[derive(Debug)]
pub(crate) struct Pooled<'a> {
    /// The engine.
    pub(crate) engine: Engine,
    /// The server.
    server: &'a Postgres,
    /// The connections, as the engine numbers them.
    servers: BTreeMap<ServerId, Connection>,
    /// What each client was told and has not read yet.
    told: BTreeMap<SessionId, Vec<u8>>,
    /// The clients the engine closed.
    pub(crate) closed: BTreeSet<SessionId>,
    /// How many connections the engine asked for.
    opened: u64,
}

impl<'a> Pooled<'a> {
    /// The engine in front of `server`, its pool of one connection.
    pub(crate) fn new(server: &'a Postgres) -> Pooled<'a> {
        Pooled {
            engine: Engine::new(Limits {
                connections: 1,
                ..Limits::DEFAULT
            }),
            server,
            servers: BTreeMap::new(),
            told: BTreeMap::new(),
            closed: BTreeSet::new(),
            opened: 0,
        }
    }

    /// A client started and logged in; what it was told.
    pub(crate) fn start(&mut self, id: u64) -> Vec<Said> {
        self.start_with(id, &[])
    }

    /// A client started with these parameters; what it was told.
    pub(crate) fn start_with(&mut self, id: u64, parameters: &[(&str, &str)]) -> Vec<Said> {
        let key = CancelKey::new(&[7; 32]).unwrap();
        let startup = Startup {
            version: Version::V3_2,
            parameters: parameters
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        };
        self.engine.client_started(
            SessionId(id),
            pool(),
            &startup,
            u32::try_from(id).unwrap(),
            &key,
        );
        self.until(id, 1)
    }

    /// A client's request sent, and what it was told back, up to as many
    /// `ReadyForQuery` as the request has queries and `Sync`s.
    pub(crate) fn ask(&mut self, id: u64, bytes: &[u8]) -> Vec<Said> {
        let ends = messages(bytes)
            .iter()
            .filter(|(tag, _)| matches!(tag, b'Q' | b'S'))
            .count();
        self.engine.client_bytes(SessionId(id), bytes);
        self.until(id, ends)
    }

    /// A simple query asked.
    pub(crate) fn query(&mut self, id: u64, sql: &str) -> Vec<Said> {
        self.ask(id, &frontend::write_query(sql.as_bytes()))
    }

    /// The engine's actions done, and the connection's answers given it,
    /// until client `id` was told `ends` `ReadyForQuery` or was closed.
    fn until(&mut self, id: u64, ends: usize) -> Vec<Said> {
        let session = SessionId(id);
        loop {
            self.run();
            let told = messages(self.told.get(&session).map_or(&[][..], Vec::as_slice));
            let ready = told.iter().filter(|(tag, _)| *tag == b'Z').count();
            if ready >= ends || self.closed.contains(&session) {
                self.told.remove(&session);
                return told;
            }
            let (server, connection) = self
                .servers
                .iter_mut()
                .next()
                .unwrap_or_else(|| panic!("session {id} waits, and no connection is open"));
            let bytes = connection.receive();
            let server = *server;
            self.engine.server_bytes(server, &bytes);
        }
    }

    /// The engine's actions done until it asks for nothing more.
    fn run(&mut self) {
        while let Some(action) = self.engine.next_action() {
            match action {
                Action::ToClient(id, bytes) => self.told.entry(id).or_default().extend(bytes),
                Action::ToServer(id, bytes) => {
                    if let Some(connection) = self.servers.get_mut(&id) {
                        connection.send(&bytes);
                    }
                }
                Action::Open(key) => {
                    self.opened += 1;
                    let (connection, reported) = self.server.log_in(&key.startup());
                    let id = ServerId(self.opened);
                    self.servers.insert(id, connection);
                    self.engine.server_opened(id, &key, reported);
                }
                Action::CloseServer(id) => {
                    if let Some(mut connection) = self.servers.remove(&id) {
                        connection.send(&frontend::write_terminate());
                    }
                }
                Action::CloseClient(id) => {
                    self.closed.insert(id);
                }
            }
        }
    }
}

/// The pool's role and database made, and a role it may become, as the
/// superuser.
pub(crate) fn prepared(server: &Postgres) {
    let PoolKey { role, database } = pool();
    let (mut superuser, _) = server.connect(SUPERUSER, "postgres");
    for sql in [
        format!("CREATE ROLE {role} LOGIN"),
        "CREATE ROLE reader".to_owned(),
        format!("GRANT reader TO {role}"),
        format!("CREATE DATABASE {database} OWNER {role}"),
    ] {
        let said = superuser.query(&sql);
        assert!(said.iter().all(|(tag, _)| *tag != b'E'), "{sql}: {said:?}");
    }
}
