// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share (§5d rule 30): the print
//! service of a test's printers and rights, the directory naming the IPP
//! Everywhere simulator (`atomos_ipp_simulator`) by its own `ipps` URI on
//! the loopback -- which the test's admission takes, the one seam -- and a
//! journal to read what it said.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::cell::{RefCell, RefMut};
use std::io::{BufRead as _, BufReader, ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_ipp::message::{self, Attribute, Group, Message, Tag, Value};
use atomos_ipp_simulator as simulator;
use atomos_journal::entry::FieldName;
use atomos_journal::message::printd::PRINT_JOB_OVER;
use atomos_journal::{Priority, Recorded, Recording, Sending};
use atomos_printd::jobs::Patience;
use atomos_printd::outcome;
use atomos_printd::printers::Admission;
use atomos_printd::service::{Caller, Places, Service, Threads, Work, started};
use atomos_printd::serving;
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;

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

/// The journal a test reads what the service said from, by the messages'
/// identities: each entry heard as the service says it, on whichever
/// thread, and kept, so that each read is everything said so far -- and a
/// test waiting for the service's next entry hears it as it is said.
pub(crate) struct Journal {
    /// The end the service's journal sends its entries to.
    sender: mpsc::Sender<Recorded>,
    /// Where the test hears them.
    receiver: Receiver<Recorded>,
    /// What was heard so far.
    kept: RefCell<Recording>,
}

impl Default for Journal {
    fn default() -> Self {
        let (sender, receiver) = mpsc::channel();
        Self {
            sender,
            receiver,
            kept: RefCell::default(),
        }
    }
}

impl Journal {
    /// The service's journal: each entry it is told sent here.
    pub(crate) fn sending(&self) -> Sending {
        Sending(self.sender.clone())
    }

    /// What was said.
    pub(crate) fn said(&self) -> Recording {
        self.heard().clone()
    }

    /// Everything said so far, kept, its borrow taken.
    fn heard(&self) -> RefMut<'_, Recording> {
        let mut kept = self.kept.borrow_mut();
        kept.entries.extend(self.receiver.try_iter());
        kept
    }

    /// How much was said: the mark a wait for the next entry starts from.
    fn mark(&self) -> usize {
        self.heard().entries.len()
    }

    /// Waits until something is said past `mark`, at most until `deadline`:
    /// whether it was.
    fn said_past(&self, mark: usize, deadline: Instant) -> bool {
        let mut kept = self.heard();
        while kept.entries.len() <= mark {
            match self
                .receiver
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(entry) => kept.entries.push(entry),
                Err(_) => return false,
            }
        }
        true
    }
}

/// The value of the field `name` of `entry`, where it has one.
pub(crate) fn field<'a>(entry: &'a Recorded, name: &FieldName) -> Option<&'a str> {
    entry
        .fields
        .iter()
        .find(|(field, _)| field == name.word())
        .map(|(_, value)| value.as_str())
}

/// The outcomes `said` holds of the job `id`, by its fields: each said at
/// the notice level.
pub(crate) fn outcomes(said: &Recording, id: i32) -> Vec<&Recorded> {
    said.of(&PRINT_JOB_OVER)
        .into_iter()
        .filter(|entry| field(entry, &outcome::JOB) == Some(id.to_string().as_str()))
        .inspect(|entry| assert_eq!(entry.priority, Priority::Notice, "{entry:?}"))
        .collect()
}

/// The final state the one outcome `said` holds of the job `id` names.
pub(crate) fn ended_as(said: &Recording, id: i32) -> String {
    let outcomes = outcomes(said, id);
    assert_eq!(outcomes.len(), 1, "one outcome of job {id}: {said:?}");
    field(outcomes[0], &outcome::STATE)
        .unwrap_or_else(|| panic!("a state: {said:?}"))
        .to_owned()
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
            Box::new(journal.sending()),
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

    /// The service, its threads started by `threads` in place of the
    /// machine's: a machine that starts fewer than it is asked for.
    pub(crate) fn threaded(self, threads: Threads) -> Self {
        let service = Arc::try_unwrap(self.service).expect("the service, not yet shared");
        Self {
            service: Arc::new(service.with_threads(threads)),
            journal: self.journal,
            directory: self.directory,
        }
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
    pub(crate) fn said(&self) -> Recording {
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
    format!("office {} {key}\n", simulated.uri())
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

/// The service of `served` on a socket of its own in `directory`, served
/// by `serving::serve` until it is `idle` for so long with no job left,
/// each caller's account read from `passwd` there where it is given --
/// the test's user named `alice` -- and from no file where it is not: the
/// socket's path, and the serving's end, which its thread sends as it
/// ends.
pub(crate) fn on_a_socket(
    served: &Served,
    directory: &Path,
    passwd: bool,
    idle: Duration,
) -> (PathBuf, Receiver<Result<serving::Ended, Errno>>) {
    let accounts = directory.join("passwd");
    if passwd {
        let uid = atomos_syscall::process::getuid().as_raw();
        std::fs::write(
            &accounts,
            format!("alice:x:{uid}:{uid}::/home/alice:/bin/sh\n"),
        )
        .expect("a passwd");
    }
    let socket = directory.join("ipp");
    let listener = UnixListener::bind(&socket).expect("a socket");
    let service = Arc::clone(&served.service);
    let path = socket.display().to_string();
    let (end, serving) = mpsc::channel();
    std::thread::spawn(move || {
        // A test that no longer waits for the end has let it go.
        let _sent = end.send(serving::serve(&listener, &path, &service, &accounts, idle));
    });
    (socket, serving)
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

/// A machine that starts no thread: the work it is handed dropped
/// unstarted, as `std::thread::Builder::spawn` drops it.
pub(crate) fn no_thread(work: Work) -> Result<(), std::io::Error> {
    drop(work);
    Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
}

/// Whether the machine of [`none_at_first`] has refused its first thread:
/// once in each test program, whose one test asks it.
static REFUSED: AtomicBool = AtomicBool::new(false);

/// A machine that starts no thread the first time it is asked -- the
/// work dropped unstarted, as [`no_thread`] drops it -- and every one
/// after.
pub(crate) fn none_at_first(work: Work) -> Result<(), std::io::Error> {
    if REFUSED.swap(true, Ordering::SeqCst) {
        started(work)
    } else {
        no_thread(work)
    }
}
