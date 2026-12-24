// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share (§5d rule 30): the print
//! service of a test's printers and rights, the directory naming the IPP
//! Everywhere simulator (`atomos_ipp_simulator`) by its own `ipps` URI on
//! the loopback -- which the test's admission takes, the one seam -- and a
//! journal to read what it said.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::io::{BufRead as _, BufReader, ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_ipp::message::{self, Attribute, Group, Message, Tag, Value};
use atomos_ipp_simulator as simulator;
use atomos_printd::jobs::Patience;
use atomos_printd::printers::Admission;
use atomos_printd::service::{Caller, Places, Service};
use atomos_printd::serving;
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_user_database::multiplexer::{self, Multiplexer, Records};
use atomos_user_database::{Database, WITHIN};

/// A page of PDF, as small as one is.
pub(crate) const PAGE: &[u8] = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
    2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
    3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]>>endobj\n\
    trailer<</Root 1 0 R>>\n%%EOF\n";

/// The admission of a test's printers: the loopback they listen on, this
/// machine's own, which the service's own admission refuses.
pub(crate) fn loopback() -> Admission {
    Box::new(|address: IpAddr| address.is_loopback())
}

/// A printer that does not answer: an `ipps` URI on the loopback where
/// nothing listens, for as long as the value lives.
pub(crate) struct Nowhere {
    /// Its URI.
    pub(crate) uri: String,
    /// The port, held on `127.0.0.1` alone: nothing else of this machine
    /// is given it while the value lives, and a connection to
    /// `127.0.0.2` at it is refused, as no listener takes it there.
    _held: TcpListener,
}

/// A printer that does not answer ([`Nowhere`]).
pub(crate) fn nowhere() -> Nowhere {
    let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
    let port = held.local_addr().expect("its address").port();
    Nowhere {
        uri: format!("ipps://127.0.0.2:{port}/ipp/print"),
        _held: held,
    }
}

/// The journal a test reads what the service said from, which wakes a
/// test waiting for the service's next word.
#[derive(Clone, Default)]
pub(crate) struct Journal(Arc<Said>);

/// What a journal holds: the text said, and the word of each line as it
/// is said.
#[derive(Default)]
struct Said {
    text: Mutex<Vec<u8>>,
    line: Condvar,
}

impl Journal {
    /// What was said.
    pub(crate) fn said(&self) -> String {
        String::from_utf8_lossy(&self.0.text.lock().expect("the journal")).into_owned()
    }

    /// How much was said: the mark a wait for the next line starts from.
    fn mark(&self) -> usize {
        self.0.text.lock().expect("the journal").len()
    }

    /// Waits until something is said past `mark`, at most until `deadline`:
    /// whether it was.
    fn said_past(&self, mark: usize, deadline: Instant) -> bool {
        let text = self.0.text.lock().expect("the journal");
        let (text, _) = self
            .0
            .line
            .wait_timeout_while(
                text,
                deadline.saturating_duration_since(Instant::now()),
                |text| text.len() <= mark,
            )
            .expect("the journal");
        text.len() > mark
    }
}

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .text
            .lock()
            .expect("the journal")
            .extend_from_slice(bytes);
        self.0.line.notify_all();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A test's patience: short pauses, a short wait on a busy printer, and a
/// job its printer took asked after at once.
pub(crate) const QUICK: Patience = Patience {
    first: Duration::from_millis(20),
    longest: Duration::from_millis(80),
    busy: Duration::from_secs(20),
    stopped: Duration::from_millis(300),
    following: Duration::from_millis(20),
    followed: Duration::from_secs(20),
    fresh: Duration::from_secs(20),
    incoming: Duration::from_secs(20),
};

/// A service with the printers and rights a test wrote.
pub(crate) struct Served {
    pub(crate) service: Arc<Service>,
    pub(crate) journal: Journal,
    pub(crate) directory: tempfile::TempDir,
}

impl Served {
    /// The service of the printers `printers` and the rights `rights`,
    /// each the file's text, reaching them on the loopback ([`loopback`]),
    /// waiting with `patience`.
    pub(crate) fn new(printers: &str, rights: &str, patience: Patience) -> Self {
        Self::with(loopback(), printers, rights, patience)
    }

    /// The service of the printers `printers` and the rights `rights`,
    /// reaching them at the addresses `admission` takes, waiting with
    /// `patience`.
    pub(crate) fn with(
        admission: Admission,
        printers: &str,
        rights: &str,
        patience: Patience,
    ) -> Self {
        let directory = tempfile::Builder::new()
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory");
        std::fs::write(directory.path().join("printers"), printers).expect("the printers");
        std::fs::write(directory.path().join("rights"), rights).expect("the rights");
        let spool = directory.path().join("jobs");
        std::fs::create_dir(&spool).expect("the spool");
        let journal = Journal::default();
        let service = Arc::new(Service::new(
            admission,
            Places {
                printers: directory.path().join("printers"),
                rights: directory.path().join("rights"),
                spool,
                longest: 1024 * 1024,
                budget: 4 * 1024 * 1024,
            },
            patience,
            Box::new(journal.clone()),
        ));
        Self {
            service,
            journal,
            directory,
        }
    }

    /// The directory's printers rewritten to `printers`.
    pub(crate) fn printers(&self, printers: &str) {
        std::fs::write(self.directory.path().join("printers"), printers).expect("the printers");
    }

    /// Where the job `id`'s document is kept.
    pub(crate) fn spooled(&self, id: i32) -> PathBuf {
        self.directory.path().join("jobs").join(id.to_string())
    }

    /// The job `id` once `holds` holds of it, within `within`: read again
    /// at each line the service says, which says each change of a job a
    /// test waits for -- that it waits for its printer, that its printer
    /// took it, that it is over.
    pub(crate) fn when(
        &self,
        id: i32,
        holds: impl Fn(&atomos_printd::jobs::Job) -> bool,
        within: Timeout,
    ) -> atomos_printd::jobs::Job {
        let deadline = Instant::now() + within.duration();
        loop {
            // The mark before the job is read: a change after the reading
            // is said past it.
            let mark = self.journal.mark();
            let job = self
                .service
                .jobs()
                .into_iter()
                .find(|job| job.id == id)
                .expect("the job");
            if holds(&job) {
                return job;
            }
            assert!(self.journal.said_past(mark, deadline), "job {id}: {job:?}");
        }
    }

    /// The service of the office printer `simulated`, at its own URI, its
    /// key the one it presents, the default, and `alice` alone with the
    /// right to it.
    pub(crate) fn office(simulated: &simulator::Printer, patience: Patience) -> Self {
        Self::new(&office(simulated), "office alice\n", patience)
    }

    /// `request` sent for `caller` over HTTP on a connection of the
    /// service's, and its answer.
    pub(crate) fn ask(&self, caller: &Caller, request: &Message) -> Message {
        let (status, body) = self.http(caller, &posted(request));
        assert_eq!(status, 200, "{body:?}");
        message::read(&body).expect("an IPP answer")
    }

    /// `sent` written on a connection of the service's answered for
    /// `caller`: the first answer's status and body.
    pub(crate) fn http(&self, caller: &Caller, sent: &[u8]) -> (u16, Vec<u8>) {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let service = Arc::clone(&self.service);
        let caller = caller.clone();
        std::thread::spawn(move || serving::connection(&service, &caller, theirs, serving::QUIET));
        answered(ours, sent)
    }

    /// What the service said.
    pub(crate) fn said(&self) -> String {
        self.journal.said()
    }

    /// The job `id` once it is over, within `within`, as
    /// [`Served::when`] waits: the service says each job's end.
    pub(crate) fn over(&self, id: i32, within: Timeout) -> atomos_printd::jobs::Job {
        self.when(id, |job| job.state.is_over(), within)
    }
}

/// The directory's line of the office printer `simulated`: at its own URI,
/// its key the one it presents, the default.
pub(crate) fn office(simulated: &simulator::Printer) -> String {
    let key = simulated.fingerprint().expect("a key");
    format!("office {} {key} default\n", simulated.uri())
}

/// `request` as an HTTP request posting it.
pub(crate) fn posted(request: &Message) -> Vec<u8> {
    let bytes = request.bytes().expect("a request");
    let mut sent = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n",
        bytes.len()
    )
    .into_bytes();
    sent.extend_from_slice(&bytes);
    sent
}

/// `sent` written on `stream`: the first answer's status and body, an
/// interim answer -- `100 Continue` -- passed over.
pub(crate) fn answered(stream: UnixStream, sent: &[u8]) -> (u16, Vec<u8>) {
    let mut ours = Uninterrupted::new(stream, Timeout::Answer.duration());
    ours.write_all(sent).expect("sent");
    first_answer(ours)
}

/// `sent` written on `stream`, a connection the service answers and
/// closes before it reads a byte of it -- one past a bound, answered
/// `503`: the answer's status and body, whether `sent` came before the
/// close or after it. A client keeps reading for an answer while it
/// writes (RFC 9112 section 9.5); a write after the close is refused
/// (`EPIPE`, unix(7)), and what the service wrote before it closed stays
/// queued for this end to read, as Linux keeps a closed Unix socket's
/// data for its peer.
pub(crate) fn answered_unread(stream: UnixStream, sent: &[u8]) -> (u16, Vec<u8>) {
    let mut ours = Uninterrupted::new(stream, Timeout::Answer.duration());
    if let Err(error) = ours.write_all(sent) {
        assert_eq!(
            error.kind(),
            ErrorKind::BrokenPipe,
            "sent: {}",
            atomos_error::said(&error)
        );
    }
    first_answer(ours)
}

/// The first answer read on `ours`, its status and body, an interim
/// answer -- `100 Continue` -- passed over.
fn first_answer(ours: Uninterrupted<UnixStream>) -> (u16, Vec<u8>) {
    let mut reader = BufReader::new(ours);
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("a status line");
        let status: u16 = line
            .split(' ')
            .nth(1)
            .and_then(|status| status.parse().ok())
            .expect("a status");
        let mut length = 0;
        loop {
            let mut field = String::new();
            reader.read_line(&mut field).expect("a field");
            if field == "\r\n" {
                break;
            }
            if let Some(value) = field.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().expect("a length");
            }
        }
        if status != 100 {
            let mut body = vec![0; length];
            reader.read_exact(&mut body).expect("the body");
            return (status, body);
        }
    }
}

/// The records of a user database that names the test's user `alice`.
pub(crate) fn alice_named() -> Records {
    let uid = atomos_syscall::process::getuid().as_raw();
    Records {
        users: vec![multiplexer::user("alice", uid)],
        ..Records::default()
    }
}

/// A service of `served` on its socket, and the user database it asks.
pub(crate) struct OnASocket {
    /// The socket's path.
    pub(crate) socket: PathBuf,
    /// The user database each caller's account is asked of, answering as
    /// the test has it answer: bound by the test for as long as it asks,
    /// as a field left to `..` goes at once.
    pub(crate) accounts: Multiplexer,
    /// The serving's end, which its thread sends as it ends.
    pub(crate) serving: Receiver<Result<serving::Ended, Errno>>,
}

/// The service of `served` on a socket of its own in `directory`, served
/// by `serving::serve` until it is `idle` for so long with no job left,
/// each caller's account asked of a user database there answering from
/// `records` -- [`alice_named`] the test's user named `alice`, the default
/// nobody named.
pub(crate) fn on_a_socket(
    served: &Served,
    directory: &Path,
    records: Records,
    idle: Duration,
) -> OnASocket {
    let accounts = Multiplexer::serving(&directory.join("userdb").join("multiplexer"), records)
        .expect("a user database");
    let database = Database::at(accounts.socket().to_path_buf(), WITHIN);
    let socket = directory.join("ipp");
    let listener = UnixListener::bind(&socket).expect("a socket");
    let service = Arc::clone(&served.service);
    let path = socket.display().to_string();
    let (end, serving) = mpsc::channel();
    std::thread::spawn(move || {
        // A test that no longer waits for the end has let it go.
        let _sent = end.send(serving::serve(&listener, &path, &service, &database, idle));
    });
    OnASocket {
        socket,
        accounts,
        serving,
    }
}

/// A caller of the account `account`, user `uid`.
pub(crate) fn caller(uid: u32, account: &str) -> Caller {
    Caller {
        uid,
        account: Some(account.to_owned()),
    }
}

/// `alice`, who may print to the office printer.
pub(crate) fn alice() -> Caller {
    caller(1000, "alice")
}

/// A request of operation `code` to the printer `printer`, its operation
/// attributes after the printer's URI `more`, its job attributes `job`,
/// its document `document`.
pub(crate) fn request(
    code: u16,
    printer: &str,
    more: Vec<Attribute>,
    job: Vec<Attribute>,
    document: &[u8],
) -> Message {
    let mut request = Message::new(code, 7);
    let mut operation = vec![
        Attribute::new(
            "attributes-charset",
            vec![Value::Charset("utf-8".to_owned())],
        ),
        Attribute::new(
            "attributes-natural-language",
            vec![Value::NaturalLanguage("en".to_owned())],
        ),
        Attribute::new(
            "printer-uri",
            vec![Value::Uri(format!("ipp://localhost/printers/{printer}"))],
        ),
        Attribute::new("requesting-user-name", vec![Value::name("mallory")]),
    ];
    operation.extend(more);
    request.groups.push(Group {
        tag: Tag::Operation,
        attributes: operation,
    });
    if !job.is_empty() {
        request.groups.push(Group {
            tag: Tag::Job,
            attributes: job,
        });
    }
    request.document = document.to_vec();
    request
}

/// A Print-Job of `document` as PDF to `printer`.
pub(crate) fn print_job(printer: &str, document: &[u8]) -> Message {
    request(
        0x0002,
        printer,
        vec![
            Attribute::new("job-name", vec![Value::name("Report")]),
            Attribute::new(
                "document-format",
                vec![Value::MimeMediaType("application/pdf".to_owned())],
            ),
        ],
        vec![Attribute::new("copies", vec![Value::Integer(2)])],
        document,
    )
}

/// The first value of the attribute `name` of the group `tag` of `answer`.
pub(crate) fn value_of<'a>(answer: &'a Message, tag: Tag, name: &str) -> Option<&'a Value> {
    answer.group(tag)?.get(name)?.values.first()
}

/// The text `status-message` says of `answer`.
pub(crate) fn status_message(answer: &Message) -> String {
    value_of(answer, Tag::Operation, "status-message")
        .and_then(Value::string)
        .unwrap_or_default()
        .to_owned()
}

/// The number of the job `answer` describes.
pub(crate) fn job_id(answer: &Message) -> i32 {
    value_of(answer, Tag::Job, "job-id")
        .and_then(Value::number)
        .expect("a job's number")
}
