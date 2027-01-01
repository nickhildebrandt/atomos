// SPDX-License-Identifier: Apache-2.0

//! The service: each IPP request a caller makes answered as an IPP printer
//! answers it (RFC 8011), for the caller the kernel named, and each job
//! queued, sent and followed by a worker of its printer's
//! ([`crate::sending`]).
//!
//! **The operations** are those a client of IPP Everywhere and libcups ask:
//! Print-Job, Validate-Job, Create-Job and Send-Document, Cancel-Job,
//! Get-Job-Attributes, Get-Jobs, Get-Printer-Attributes, and CUPS's
//! CUPS-Get-Default and CUPS-Get-Printers, which libcups lists printers
//! by; and Hold-Job and Release-Job (RFC 8011 sections 4.3.5 and 4.3.6),
//! by which an owner holds a job waiting its turn and prints a held one --
//! among them a job held as its printer may have printed it already
//! ([`State::Held`]), which its owner prints again by Release-Job or drops
//! by Cancel-Job. Any other is `server-error-operation-not-supported`.
//!
//! **Who asks.** A request speaks for the [`Caller`] the kernel named on
//! its connection: the account a job is printed for, its owner, and the one
//! its rights are judged for, whatever `requesting-user-name` says. A
//! caller sees and changes its own jobs alone, and lists only the printers
//! it may print to; one without the right to a printer is refused it,
//! saying so (`client-error-forbidden`).
//!
//! **A job is refused before it is queued** where it cannot be printed as
//! asked: a printer the directory does not name, a document that is no PDF,
//! a ticket the printer's description does not hold, a printer at no
//! address of the local networks, one that shows another key than the one
//! confirmed -- each said naming the printer ([`Standing::is_refusal`]) --
//! or one that takes no PDF ([`Standing::RasterOnly`]). A printer that
//! does not answer now is no reason to refuse: its job is queued, and sent
//! once it does.
//!
//! **Nothing leaves the machine for a printer the directory does not
//! name.** A printer is reached only as its entry says, as it is asked
//! about or sent a job; an empty directory resolves no name, judges no
//! address and connects nowhere, whatever a caller asks (the coordinator,
//! 2026-12-24).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use atomos_ipp::client::Printer;
use atomos_ipp::message::{Attribute, Group, Message, OutOfBand, Tag, Value};
use atomos_ipp::printer::Description;
use atomos_ipp::status::Status;
use atomos_ipp::ticket::Ticket;
use atomos_journal::message::printd::{
    PRINT_DIRECTORY_UNREAD, PRINT_DOCUMENT_NOT_REMOVED, PRINT_JOB_OVER, PRINT_JOB_WAITING,
    PRINT_REQUEST_FAILED, PRINTER_ADDRESS_REFUSED, PRINTER_KEY_CHANGED, PRINTER_KEY_NOT_CONFIRMED,
    PRINTER_UNPRINTABLE,
};
use atomos_journal::{Journal, Priority};

use crate::directory::{self, Entry, Printers, Rights};
use crate::jobs::{Job, Patience, State};
use crate::outcome;
use crate::printers::{self, Admission, Described, PDF, Standing};

/// The most jobs not yet over the service holds.
pub const MOST_JOBS: usize = 64;

/// The most jobs not yet over the service holds for one account.
pub const MOST_JOBS_AN_ACCOUNT: usize = 16;

/// The most jobs over the service remembers, for Get-Jobs and
/// Get-Job-Attributes: the oldest is forgotten first.
pub const KEPT_OVER: usize = 128;

/// The longest document the service takes, in bytes.
pub const LONGEST_DOCUMENT: u64 = 256 * 1024 * 1024;

/// The most the service keeps of the documents of the jobs not over: 2 GiB,
/// half a gibibyte of it for one account's, so that no caller fills the
/// machine's disk, nor keeps the others from printing.
pub const SPOOL_BUDGET: u64 = 2 * 1024 * 1024 * 1024;

/// A document of no format said: the service looks at it.
const OCTET_STREAM: &str = "application/octet-stream";

/// What a PDF begins with (ISO 32000-2 section 7.5.2).
const PDF_HEADER: &[u8] = b"%PDF-";

/// The `job-hold-until` of a job held until its owner releases it (RFC
/// 8011 section 5.2.2).
const INDEFINITE: &str = "indefinite";

/// The `job-hold-until` of a job not held.
const NO_HOLD: &str = "no-hold";

/// Why a job held for a doubt, which its owner neither printed again nor
/// dropped in time, is aborted.
const UNRELEASED: &str = "its printer may have printed it, and it was not sent again: its owner \
                          neither printed it again nor dropped it while it was held";

/// Whether `until` is a `job-hold-until` the service has: held until
/// released, or not held -- it has no named periods of the day.
fn is_held_until(until: &str) -> bool {
    until == INDEFINITE || until == NO_HOLD
}

/// The host the service names itself by in the URIs it gives, as CUPS
/// does on its local socket.
const HOST: &str = "ipp://localhost";

/// IPP's operation codes the service answers (RFC 8011 section 5.4.15;
/// CUPS's Implementation of IPP for the last two).
mod code {
    /// Print-Job: a job and its document in one request.
    pub(super) const PRINT_JOB: u16 = 0x0002;
    /// Validate-Job: whether a job would be taken, nothing queued.
    pub(super) const VALIDATE_JOB: u16 = 0x0004;
    /// Create-Job: a job whose document follows.
    pub(super) const CREATE_JOB: u16 = 0x0005;
    /// Send-Document: the document of a created job.
    pub(super) const SEND_DOCUMENT: u16 = 0x0006;
    /// Cancel-Job.
    pub(super) const CANCEL_JOB: u16 = 0x0008;
    /// Get-Job-Attributes.
    pub(super) const GET_JOB_ATTRIBUTES: u16 = 0x0009;
    /// Get-Jobs.
    pub(super) const GET_JOBS: u16 = 0x000A;
    /// Get-Printer-Attributes.
    pub(super) const GET_PRINTER_ATTRIBUTES: u16 = 0x000B;
    /// Hold-Job: a job waiting its turn held until it is released.
    pub(super) const HOLD_JOB: u16 = 0x000C;
    /// Release-Job: a held job queued again.
    pub(super) const RELEASE_JOB: u16 = 0x000D;
    /// CUPS-Get-Default: the default printer, CUPS's own operation.
    pub(super) const CUPS_GET_DEFAULT: u16 = 0x4001;
    /// CUPS-Get-Printers: every printer, CUPS's own operation.
    pub(super) const CUPS_GET_PRINTERS: u16 = 0x4002;
}

/// Every operation the service answers, in the order of their codes.
pub const OPERATIONS: [u16; 12] = [
    code::PRINT_JOB,
    code::VALIDATE_JOB,
    code::CREATE_JOB,
    code::SEND_DOCUMENT,
    code::CANCEL_JOB,
    code::GET_JOB_ATTRIBUTES,
    code::GET_JOBS,
    code::GET_PRINTER_ATTRIBUTES,
    code::HOLD_JOB,
    code::RELEASE_JOB,
    code::CUPS_GET_DEFAULT,
    code::CUPS_GET_PRINTERS,
];

/// The statuses the service answers with, beyond those `Status` names.
mod status {
    use atomos_ipp::status::Status;

    /// successful-ok-ignored-or-substituted-attributes.
    pub(super) const IGNORED: Status = Status(0x0001);
    /// client-error-bad-request.
    pub(super) const BAD_REQUEST: Status = Status(0x0400);
    /// client-error-forbidden: the caller may not print there.
    pub(super) const FORBIDDEN: Status = Status(0x0401);
    /// client-error-not-possible.
    pub(super) const NOT_POSSIBLE: Status = Status(0x0404);
    /// client-error-not-found.
    pub(super) const NOT_FOUND: Status = Status(0x0406);
    /// client-error-request-entity-too-large.
    pub(super) const TOO_LARGE: Status = Status(0x0408);
    /// client-error-document-format-not-supported.
    pub(super) const FORMAT: Status = Status(0x040A);
    /// client-error-attributes-or-values-not-supported.
    pub(super) const ATTRIBUTES: Status = Status(0x040B);
    /// client-error-charset-not-supported.
    pub(super) const CHARSET: Status = Status(0x040D);
    /// server-error-internal-error.
    pub(super) const INTERNAL: Status = Status(0x0500);
    /// server-error-operation-not-supported.
    pub(super) const OPERATION: Status = Status(0x0501);
    /// server-error-version-not-supported.
    pub(super) const VERSION: Status = Status(0x0503);
    /// server-error-not-accepting-jobs.
    pub(super) const NOT_ACCEPTING: Status = Status(0x0506);
    /// server-error-multiple-document-jobs-not-supported.
    pub(super) const DOCUMENTS: Status = Status(0x0509);
    /// server-error-too-many-jobs.
    pub(super) const TOO_MANY: Status = Status(0x050B);
}

/// Who asks: the user the kernel named on the connection, and the account
/// it is, where it is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The user's number.
    pub uid: u32,
    /// Its account's name; none for a user of no account.
    pub account: Option<String>,
}

/// Where the service reads and keeps what it does not hold in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The directory's printers ([`directory::PRINTERS`]).
    pub printers: PathBuf,
    /// The print rights ([`directory::RIGHTS`]).
    pub rights: PathBuf,
    /// The directory a job's document is kept in until it is over: the
    /// service's alone.
    pub spool: PathBuf,
    /// The longest document it keeps there, in bytes:
    /// [`LONGEST_DOCUMENT`] on a machine.
    pub longest: u64,
    /// The most it keeps there of the documents of the jobs not over, in
    /// bytes -- a quarter of it for one account's: [`SPOOL_BUDGET`] on a
    /// machine.
    pub budget: u64,
}

/// A refusal: the status a request is answered with, and what a person is
/// told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The status.
    pub status: Status,
    /// What is said.
    pub message: String,
}

impl Refusal {
    fn new(status: Status, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

/// What the service holds, under one lock.
#[derive(Debug, Default)]
pub(crate) struct Held {
    /// Its jobs, by their numbers.
    pub(crate) jobs: BTreeMap<i32, Job>,
    /// The next job's number.
    next: i32,
    /// When each job waiting is to be sent again, and since when it waits.
    pub(crate) due: BTreeMap<i32, (Instant, Instant)>,
    /// The printers whose worker runs.
    pub(crate) workers: BTreeSet<String>,
    /// The jobs said to wait for a thread no machine started for their
    /// printer's worker: each said once, until a worker starts for it.
    unstarted: BTreeSet<i32>,
    /// How each printer stood when last asked, and when.
    standings: BTreeMap<String, (Instant, Standing)>,
}

/// Work the service hands a thread of its own: a connection answered, a
/// printer's jobs sent.
pub type Work = Box<dyn FnOnce() + Send + 'static>;

/// How the service starts a thread for [`Work`]: on a machine,
/// [`started`]; a test's stands for a machine that starts no more.
pub type Threads = fn(Work) -> Result<(), std::io::Error>;

/// `work` started on a thread of its own, as the machine starts one.
///
/// # Errors
///
/// Where the machine starts no thread: its unit's bound of tasks met
/// (`TasksMax=`), or its memory.
pub fn started(work: Work) -> Result<(), std::io::Error> {
    std::thread::Builder::new().spawn(work).map(drop)
}

/// The service: which addresses its printers may be reached at, where it
/// reads and keeps its files, its patience, its jobs, and its journal.
pub struct Service {
    admission: Admission,
    places: Places,
    pub(crate) patience: Patience,
    held: Mutex<Held>,
    pub(crate) changed: Condvar,
    journal: Mutex<Box<dyn Journal + Send>>,
    /// When it started, which its printers' up time counts from.
    started: Instant,
    /// How it starts its threads.
    threads: Threads,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Service")
            .field("places", &self.places)
            .field("patience", &self.patience)
            .finish_non_exhaustive()
    }
}

impl Service {
    /// The service, reaching its printers at the addresses `admission`
    /// takes -- on a machine `atomos_mdns::admission::admits` -- its files
    /// at `places`, waiting on printers with `patience`, saying what it
    /// does on `journal`. Its spool is emptied of what a run before it
    /// left.
    #[must_use]
    pub fn new(
        admission: Admission,
        places: Places,
        patience: Patience,
        journal: Box<dyn Journal + Send>,
    ) -> Self {
        let service = Self {
            admission,
            places,
            patience,
            held: Mutex::new(Held {
                next: 1,
                ..Held::default()
            }),
            changed: Condvar::new(),
            journal: Mutex::new(journal),
            started: Instant::now(),
            threads: started,
        };
        service.swept();
        service
    }

    /// The service, its threads started by `threads` in place of the
    /// machine's ([`started`]).
    #[must_use]
    pub fn with_threads(self, threads: Threads) -> Self {
        Self { threads, ..self }
    }

    /// `work` started on a thread of the service's own.
    ///
    /// # Errors
    ///
    /// Where no thread could be started for it.
    pub(crate) fn thread(&self, work: Work) -> Result<(), std::io::Error> {
        (self.threads)(work)
    }

    /// The service's state, locked.
    pub(crate) fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The service's journal, locked, handed to `said`: what its threads
    /// say goes there, each entry through atomos-journal's `say` from the
    /// line that says it.
    pub(crate) fn journal(&self, said: impl FnOnce(&mut dyn Journal)) {
        said(&mut **self.journal.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Whether the service holds no job that is not over: it may end -- a
    /// job created whose document did not come in time aborted first.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.expired();
        self.held().jobs.values().all(|job| job.state.is_over())
    }

    /// The jobs the service holds, as they are now.
    #[must_use]
    pub fn jobs(&self) -> Vec<Job> {
        self.held().jobs.values().cloned().collect()
    }

    /// The spool emptied of the documents a run before this one left: its
    /// jobs ended with it.
    fn swept(&self) {
        let Ok(entries) = std::fs::read_dir(&self.places.spool) else {
            return;
        };
        for entry in entries.flatten() {
            if let Err(error) = std::fs::remove_file(entry.path()) {
                self.journal(|journal| {
                    journal.say(
                        Priority::Warning,
                        &PRINT_DOCUMENT_NOT_REMOVED,
                        format_args!(
                            "{}, a document a run before this one left, could not be removed: {}",
                            entry.path().display(),
                            atomos_error::said(&error)
                        ),
                    );
                });
            }
        }
    }

    /// What a request could not be answered for, `what`, said with `error`
    /// on the journal, and the refusal that says it to the caller.
    fn internal(&self, what: &str, error: &dyn std::error::Error) -> Refusal {
        self.journal(|journal| {
            journal.say(
                Priority::Error,
                &PRINT_REQUEST_FAILED,
                format_args!("{what}: {}", atomos_error::said(error)),
            );
        });
        Refusal::new(status::INTERNAL, what)
    }

    /// Where the document of the job `id` is kept.
    pub(crate) fn spooled(&self, id: i32) -> PathBuf {
        self.places.spool.join(id.to_string())
    }

    /// The directory's printers and the print rights, as their files
    /// say now.
    fn directory(&self) -> Result<(Printers, Rights), Refusal> {
        let read = |path: &Path| std::fs::read_to_string(path).or_else(absent_is_empty);
        let printers = read(&self.places.printers)
            .map_err(|error| self.unread(&self.places.printers, &error))
            .and_then(|text| {
                directory::Printers::read(&text)
                    .map_err(|error| self.unread(&self.places.printers, &error))
            })?;
        let rights = read(&self.places.rights)
            .map_err(|error| self.unread(&self.places.rights, &error))
            .and_then(|text| {
                directory::Rights::read(&text)
                    .map_err(|error| self.unread(&self.places.rights, &error))
            })?;
        Ok((printers, rights))
    }

    /// A file of the directory that could not be read, said on the journal
    /// and to the caller.
    fn unread(&self, path: &Path, error: &dyn std::error::Error) -> Refusal {
        self.journal(|journal| {
            journal.say(
                Priority::Error,
                &PRINT_DIRECTORY_UNREAD,
                format_args!(
                    "{} could not be read, and no printer is served until it is: {}",
                    path.display(),
                    atomos_error::said(error)
                ),
            );
        });
        Refusal::new(
            status::INTERNAL,
            "the print service's printers could not be read; the journal says why",
        )
    }

    /// The directory's printer of `name`, as its file says now.
    pub(crate) fn entry(&self, name: &str) -> Option<Entry> {
        let (printers, _) = self.directory().ok()?;
        printers.named(name).cloned()
    }

    /// The client of the printer `entry`, at an address the service's
    /// admission takes -- or how it stands where it is reached at none.
    pub(crate) fn client(&self, entry: &Entry) -> Result<Printer, Standing> {
        printers::client(entry, &*self.admission)
    }

    /// How `entry` stands now, taken from when it was last asked where
    /// that is fresh ([`Patience::fresh`]); a printer that does not prove
    /// itself, or is at no address the service reaches, said on the
    /// journal by its name, and so is one that states neither raster atomos
    /// sends.
    pub(crate) fn standing(&self, entry: &Entry, account: &str) -> Standing {
        if let Some((when, standing)) = self.held().standings.get(&entry.name)
            && when.elapsed() < self.patience.fresh
        {
            return standing.clone();
        }
        let standing = printers::standing(entry, &*self.admission, account);
        let refused = match &standing {
            Standing::KeyChanged { .. } => Some(&PRINTER_KEY_CHANGED),
            Standing::Unadmitted { .. } => Some(&PRINTER_ADDRESS_REFUSED),
            Standing::Unconfirmed { .. } => Some(&PRINTER_KEY_NOT_CONFIRMED),
            _ => None,
        };
        if let (Some(message), Some(hindrance)) = (refused, standing.hindrance()) {
            self.journal(|journal| journal.say(Priority::Warning, message, hindrance));
        }
        // A printer printerraster's rule writes no page for, said as its
        // listing says it (`printer-state-message`), each time it is asked
        // anew.
        if let Some(unprintable) = standing.described().and_then(Described::unprintable) {
            self.journal(|journal| {
                journal.say(
                    Priority::Notice,
                    &PRINTER_UNPRINTABLE,
                    format_args!("the printer {}: {unprintable}", entry.name),
                );
            });
        }
        self.held()
            .standings
            .insert(entry.name.clone(), (Instant::now(), standing.clone()));
        standing
    }

    /// The answer to `request`, asked by `caller`, its document -- for
    /// Print-Job and Send-Document -- read from `document`.
    pub fn answer(
        self: &Arc<Self>,
        caller: &Caller,
        request: &Message,
        document: &mut dyn Read,
    ) -> Message {
        let answered = self.answered(caller, request, document);
        let (status, message, groups) = match answered {
            Ok((status, groups)) => (status, None, groups),
            Err(refusal) => (refusal.status, Some(refusal.message), Vec::new()),
        };
        let mut answer = Message::new(status.0, request.request);
        answer.version = request.version.min(atomos_ipp::message::Version::TWO);
        let mut operation = vec![
            Attribute::new(
                "attributes-charset",
                vec![Value::Charset("utf-8".to_owned())],
            ),
            Attribute::new(
                "attributes-natural-language",
                vec![Value::NaturalLanguage("en".to_owned())],
            ),
        ];
        if let Some(message) = message {
            operation.push(Attribute::new(
                "status-message",
                vec![Value::text(&bounded(&message))],
            ));
        }
        answer.groups.push(Group {
            tag: Tag::Operation,
            attributes: operation,
        });
        answer.groups.extend(groups);
        answer
    }

    /// The status and groups `request` is answered with, or why it is
    /// refused.
    fn answered(
        self: &Arc<Self>,
        caller: &Caller,
        request: &Message,
        document: &mut dyn Read,
    ) -> Result<(Status, Vec<Group>), Refusal> {
        if !(1..=2).contains(&request.version.major) {
            return Err(Refusal::new(
                status::VERSION,
                "the service speaks IPP 1.1 and 2.0",
            ));
        }
        if !(1..=0x7FFF_FFFF).contains(&request.request) {
            return Err(Refusal::new(
                status::BAD_REQUEST,
                "a request is numbered from 1 to 2147483647",
            ));
        }
        let operation = request.group(Tag::Operation).ok_or_else(|| {
            Refusal::new(
                status::BAD_REQUEST,
                "the request holds no operation attributes",
            )
        })?;
        let first = operation
            .attributes
            .first()
            .map(|attribute| attribute.name.as_str());
        let second = operation
            .attributes
            .get(1)
            .map(|attribute| attribute.name.as_str());
        if first != Some("attributes-charset") || second != Some("attributes-natural-language") {
            return Err(Refusal::new(
                status::BAD_REQUEST,
                "the request's first attributes are not its charset and its language",
            ));
        }
        let charset = operation.attributes[0]
            .values
            .first()
            .and_then(Value::string);
        if !charset.is_some_and(|charset| {
            charset.eq_ignore_ascii_case("utf-8") || charset.eq_ignore_ascii_case("us-ascii")
        }) {
            return Err(Refusal::new(status::CHARSET, "the service speaks UTF-8"));
        }
        let Some(account) = caller.account.clone() else {
            return Err(Refusal::new(
                status::FORBIDDEN,
                "the caller is no account of this machine, and prints nothing",
            ));
        };
        let asked = Asked {
            caller,
            account,
            request,
        };
        match request.code {
            code::PRINT_JOB => self.print_job(&asked, document),
            code::VALIDATE_JOB => self.validate_job(&asked),
            code::CREATE_JOB => self.create_job(&asked),
            code::SEND_DOCUMENT => self.send_document(&asked, document),
            code::CANCEL_JOB => self.cancel_job(&asked),
            code::GET_JOB_ATTRIBUTES => self.get_job_attributes(&asked),
            code::GET_JOBS => Ok(self.get_jobs(&asked)),
            code::GET_PRINTER_ATTRIBUTES => self.get_printer_attributes(&asked),
            code::HOLD_JOB => self.hold_job(&asked),
            code::RELEASE_JOB => self.release_job(&asked),
            code::CUPS_GET_DEFAULT => self.cups_get_default(&asked),
            code::CUPS_GET_PRINTERS => self.cups_get_printers(&asked),
            _ => Err(Refusal::new(
                status::OPERATION,
                "the service does not answer that operation",
            )),
        }
    }

    /// The printer the request's `printer-uri` names, and that the caller
    /// may print to.
    fn printer(&self, asked: &Asked<'_>) -> Result<Entry, Refusal> {
        let (printers, rights) = self.directory()?;
        let uri = asked
            .operation("printer-uri")
            .and_then(Value::string)
            .ok_or_else(|| Refusal::new(status::BAD_REQUEST, "the request names no printer-uri"))?;
        let name = printer_name(uri).ok_or_else(|| {
            Refusal::new(
                status::NOT_FOUND,
                "the printer-uri names no printer of this service",
            )
        })?;
        let entry = printers.named(name).ok_or_else(|| {
            Refusal::new(status::NOT_FOUND, format!("there is no printer {name}"))
        })?;
        if !rights.may_print(&asked.account, &entry.name) {
            return Err(Refusal::new(
                status::FORBIDDEN,
                format!("{} has no right to print to {}", asked.account, entry.name),
            ));
        }
        Ok(entry.clone())
    }

    /// The job the request names, by `job-uri` or by `printer-uri` and
    /// `job-id`, where it is the caller's.
    fn job_named(&self, asked: &Asked<'_>) -> Result<i32, Refusal> {
        let id = match asked.operation("job-uri").and_then(Value::string) {
            Some(uri) => job_number(uri),
            None => asked.operation("job-id").and_then(Value::number),
        }
        .ok_or_else(|| Refusal::new(status::BAD_REQUEST, "the request names no job"))?;
        let held = self.held();
        match held.jobs.get(&id) {
            Some(job) if job.uid == asked.caller.uid => Ok(id),
            _ => Err(Refusal::new(
                status::NOT_FOUND,
                format!("the caller has no job {id}"),
            )),
        }
    }

    /// The job `asked` describes, for `entry`, refused where it cannot be
    /// printed as asked.
    fn judged(&self, asked: &Asked<'_>, entry: &Entry) -> Result<(Job, Vec<String>), Refusal> {
        let format = asked
            .operation("document-format")
            .and_then(Value::string)
            .map_or_else(|| OCTET_STREAM.to_owned(), str::to_ascii_lowercase);
        if format != PDF && format != OCTET_STREAM {
            return Err(Refusal::new(
                status::FORMAT,
                format!("the service prints PDF, and the document is {format}"),
            ));
        }
        let standing = self.standing(entry, &asked.account);
        match &standing {
            Standing::Ready(_) | Standing::Unreachable(_) => {}
            Standing::RasterOnly(_) => {
                return Err(Refusal::new(
                    status::FORMAT,
                    standing.hindrance().unwrap_or_default(),
                ));
            }
            Standing::Unadmitted { .. }
            | Standing::Unconfirmed { .. }
            | Standing::KeyChanged { .. } => {
                return Err(Refusal::new(
                    status::NOT_ACCEPTING,
                    standing.hindrance().unwrap_or_default(),
                ));
            }
        }
        // A printer printerraster's rule writes no page for is sent no
        // document at all -- never the PDF it may take -- as it is listed:
        // not accepting, saying why in its listing's words.
        if let Some(unprintable) = standing.described().and_then(Described::unprintable) {
            return Err(Refusal::new(status::NOT_ACCEPTING, unprintable.to_string()));
        }
        let name = asked
            .operation("job-name")
            .or_else(|| asked.operation("document-name"))
            .and_then(Value::string)
            .map_or_else(|| "Untitled".to_owned(), bounded);
        let template = asked.request.group(Tag::Job);
        let keyword = |name: &str| {
            template
                .and_then(|group| group.get(name))
                .and_then(|attribute| attribute.values.first())
                .and_then(Value::string)
                .map(str::to_owned)
        };
        let copies = template
            .and_then(|group| group.get("copies"))
            .and_then(|attribute| attribute.values.first())
            .and_then(Value::number)
            .unwrap_or(1);
        // RFC 8011 section 5.2.2: held until released, or not held; another
        // period, which the service has none of, ignored.
        let until = keyword("job-hold-until");
        let honoured = |name: &str| {
            ["copies", "sides", "print-color-mode", "media"].contains(&name)
                || name == "job-hold-until" && until.as_deref().is_some_and(is_held_until)
        };
        let ignored: Vec<String> = template.map_or_default(|group| {
            group
                .attributes
                .iter()
                .map(|attribute| attribute.name.clone())
                .filter(|name| !honoured(name))
                .collect()
        });
        let job = Job {
            id: 0,
            uuid: String::new(),
            printer: entry.name.clone(),
            account: asked.account.clone(),
            uid: asked.caller.uid,
            name,
            format: PDF.to_owned(),
            copies,
            sides: keyword("sides"),
            colour_mode: keyword("print-color-mode"),
            media: keyword("media"),
            state: State::Incoming,
            message: None,
            impressions: None,
            attempts: 0,
            sendings: 0,
            withdrawn: false,
            hold: until.as_deref() == Some(INDEFINITE),
            created: Instant::now(),
            processing: None,
            completed: None,
            size: 0,
        };
        if let Some(described) = standing.described() {
            ticket(&job)
                .held_to(&described.description)
                .map_err(|unsupported| {
                    Refusal::new(status::ATTRIBUTES, atomos_error::said(&unsupported))
                })?;
        }
        Ok((job, ignored))
    }

    /// The job `job` made the service's: numbered, given a UUID, and held,
    /// within the service's bounds.
    fn admitted(&self, mut job: Job) -> Result<i32, Refusal> {
        self.expired();
        let uuid =
            job_uuid().map_err(|error| self.internal("a job could not be given a UUID", &error))?;
        let mut held = self.held();
        let open = held.jobs.values().filter(|kept| !kept.state.is_over());
        let (all, theirs) = open.fold((0, 0), |(all, theirs), kept| {
            (all + 1, theirs + usize::from(kept.account == job.account))
        });
        if all >= MOST_JOBS || theirs >= MOST_JOBS_AN_ACCOUNT {
            return Err(Refusal::new(
                status::TOO_MANY,
                "the service holds as many jobs as it takes",
            ));
        }
        job.id = held.next;
        job.uuid = uuid;
        held.next = held.next.checked_add(1).unwrap_or(1);
        held.jobs.insert(job.id, job.clone());
        forget_oldest_over(&mut held);
        Ok(job.id)
    }

    /// `document` kept for the job `id`, a PDF no longer than the places'
    /// longest ([`Places::longest`]) nor than what is left of their budget
    /// ([`Places::budget`]), which the job holds while it is not over.
    fn spool(&self, id: i32, document: &mut dyn Read) -> Result<(), Refusal> {
        let path = self.spooled(id);
        let mut file = match File::create_new(&path) {
            Ok(file) => file,
            // Its document is being sent on another connection: that one's.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(Refusal::new(
                    status::NOT_POSSIBLE,
                    format!("job {id} has its document already"),
                ));
            }
            Err(error) => {
                return Err(self.internal(
                    &format!("a document could not be kept for job {id}"),
                    &error,
                ));
            }
        };
        let allowed = self.reserved(id);
        let mut reading = Reading {
            document,
            failed: false,
        };
        let document = &mut reading;
        let kept = (|| -> Result<Result<u64, Refusal>, std::io::Error> {
            let mut header = [0; PDF_HEADER.len()];
            let mut head = 0;
            while head < header.len() {
                let read = document.read(&mut header[head..])?;
                if read == 0 {
                    break;
                }
                head += read;
            }
            if header[..head] != *PDF_HEADER {
                return Ok(Err(Refusal::new(status::FORMAT, "the document is no PDF")));
            }
            file.write_all(&header)?;
            let copied = std::io::copy(&mut document.take(allowed), &mut file)?;
            let size = copied + u64::try_from(head).unwrap_or(0);
            if size >= allowed {
                return Ok(Err(Refusal::new(
                    status::TOO_LARGE,
                    if allowed <= self.places.longest {
                        "the documents waiting to be printed take the room the service gives them: \
                         print it once they are printed"
                    } else {
                        "the document is longer than the service takes"
                    },
                )));
            }
            file.sync_all()?;
            Ok(Ok(size))
        })();
        let refusal = match kept {
            Ok(Ok(size)) => {
                self.held().jobs.entry(id).and_modify(|job| job.size = size);
                return Ok(());
            }
            Ok(Err(refusal)) => refusal,
            // The caller's document broke off: its fault, not the
            // service's.
            Err(error) if reading.failed => Refusal::new(
                status::BAD_REQUEST,
                format!(
                    "the document could not be read: {}",
                    atomos_error::said(&error)
                ),
            ),
            Err(error) => self.internal(
                &format!("a document could not be kept for job {id}"),
                &error,
            ),
        };
        self.held().jobs.entry(id).and_modify(|job| job.size = 0);
        let _ = std::fs::remove_file(&path);
        Err(refusal)
    }

    /// What the job `id` may keep of a document, held for it: the places'
    /// longest, or what is left of their budget, of all of it or of its
    /// account's quarter, where that is less -- one byte more, so that a
    /// document that fills it is told from one that does not.
    fn reserved(&self, id: i32) -> u64 {
        let mut held = self.held();
        let account = held.jobs.get(&id).map(|job| job.account.clone());
        let (all, theirs) = held
            .jobs
            .values()
            .filter(|job| job.id != id && !job.state.is_over())
            .fold((0, 0), |(all, theirs), job| {
                let size: u64 = job.size;
                (
                    all + size,
                    theirs
                        + if Some(&job.account) == account.as_ref() {
                            size
                        } else {
                            0
                        },
                )
            });
        let budget = self.places.budget;
        let allowed = self
            .places
            .longest
            .saturating_add(1)
            .min(budget.saturating_sub(all).saturating_add(1))
            .min((budget / 4).saturating_sub(theirs).saturating_add(1));
        held.jobs.entry(id).and_modify(|job| job.size = allowed);
        allowed
    }

    /// The job `id`, its document kept, queued and its printer's worker
    /// started where none runs -- or held, where its owner asked it held.
    fn queued(self: &Arc<Self>, id: i32) {
        let printer = {
            let mut held = self.held();
            let queued = held
                .jobs
                .get_mut(&id)
                .filter(|job| !job.withdrawn)
                .map(|job| {
                    if job.hold {
                        job.moved(State::Held { doubt: None }).map(|()| None)
                    } else {
                        job.moved(State::Queued).map(|()| Some(job.printer.clone()))
                    }
                });
            // Cancelled while its document was kept: the document goes
            // with it.
            let Some(Ok(printer)) = queued else {
                drop(held);
                self.ended(id, State::Cancelled);
                return;
            };
            printer
        };
        if let Some(printer) = printer {
            self.working(&printer);
        }
    }

    /// The worker of `printer` told of a job queued, and started where none
    /// runs.
    fn working(self: &Arc<Self>, printer: &str) {
        if !self.held().workers.insert(printer.to_owned()) {
            self.changed.notify_all();
            return;
        }
        self.worker(printer);
    }

    /// A worker started for each printer that has a job to send or follow
    /// and none runs for it: one that the machine could start no thread
    /// for when its job came. The service's serving does so at each wake --
    /// each connection, and once its idle time where none comes.
    pub fn woken(self: &Arc<Self>) {
        let unworked: Vec<String> = {
            let mut held = self.held();
            let wanting: BTreeSet<String> = held
                .jobs
                .values()
                .filter(|job| is_to_send(&job.state))
                .map(|job| job.printer.clone())
                .collect();
            wanting
                .into_iter()
                .filter(|printer| held.workers.insert(printer.clone()))
                .collect()
        };
        for printer in unworked {
            self.worker(&printer);
        }
    }

    /// The worker of `printer` started, its place in `workers` taken
    /// already. Where the machine starts no thread, the place is let go
    /// and every job of the printer that no worker sends said to wait:
    /// also one whose request found the place taken while this thread was
    /// asked for, and so started none of its own. Each is said once, not
    /// again at each start that fails after it -- each connection under
    /// the same pressure -- until a worker starts for it. Each is taken up
    /// at the service's next wake ([`Service::woken`]) or with its
    /// printer's next job.
    fn worker(self: &Arc<Self>, printer: &str) {
        let service = Arc::clone(self);
        let working = printer.to_owned();
        let started = self.thread(Box::new(move || crate::sending::work(&service, &working)));
        let mut held = self.held();
        let Held {
            jobs, unstarted, ..
        } = &mut *held;
        let Err(error) = started else {
            // Said again only should a later start fail anew.
            unstarted.retain(|id| jobs.get(id).is_none_or(|job| job.printer != printer));
            return;
        };
        let waiting: Vec<i32> = jobs
            .values()
            .filter(|job| job.printer == printer && is_to_send(&job.state))
            .map(|job| job.id)
            .filter(|id| unstarted.insert(*id))
            .collect();
        held.workers.remove(printer);
        drop(held);
        let said = atomos_error::said(&error);
        self.journal(|journal| {
            for id in waiting {
                journal.say(
                    Priority::Warning,
                    &PRINT_JOB_WAITING,
                    format_args!(
                        "job {id} waits for the printer {printer}: no thread could be started \
                         to send it: {said}; a thread is asked for again with the printer's \
                         next job, the service's next connection, or within a minute"
                    ),
                );
            }
        });
    }

    /// The job `id`, held for a doubt, aborted, never sent again: its owner
    /// neither printed it again nor dropped it within
    /// [`Patience::stopped`]. Judged and ended under one lock, so that a job
    /// its owner releases at the same moment is either released or aborted,
    /// never both; one released, dropped or held anew since is left.
    pub(crate) fn unreleased(&self, id: i32) {
        let over = {
            let mut held = self.held();
            let now = Instant::now();
            let unreleased = held.due.get(&id).is_some_and(|(due, _)| *due <= now)
                && held
                    .jobs
                    .get(&id)
                    .is_some_and(|job| matches!(job.state, State::Held { doubt: Some(_) }));
            unreleased
                .then(|| ending(&mut held, id, State::Aborted(UNRELEASED.to_owned())))
                .flatten()
        };
        if let Some(job) = &over {
            self.unspooled(job.id);
        }
        self.announced(over.as_ref());
    }

    /// The job `id` ended in `state`, where it is not over yet: its
    /// document removed and its outcome said on the journal.
    pub(crate) fn ended(&self, id: i32, state: State) {
        // Its document goes first, so that a job seen over has none kept.
        self.unspooled(id);
        let over = ending(&mut self.held(), id, state);
        self.announced(over.as_ref());
    }

    /// The document of the job `id` removed, where it is kept.
    fn unspooled(&self, id: i32) {
        if let Err(error) = std::fs::remove_file(self.spooled(id))
            && error.kind() != std::io::ErrorKind::NotFound
        {
            self.journal(|journal| {
                journal.say(
                    Priority::Warning,
                    &PRINT_DOCUMENT_NOT_REMOVED,
                    format_args!(
                        "the document of job {id} could not be removed: {}",
                        atomos_error::said(&error)
                    ),
                );
            });
        }
    }

    /// The outcome of `over`, where a job ended, said on the journal --
    /// its line, and each of its values a field of the entry's own -- and
    /// the workers told.
    fn announced(&self, over: Option<&Job>) {
        if let Some(job) = over {
            let line = outcome::line(job);
            let fields = outcome::fields(job);
            self.journal(|journal| {
                journal.record(
                    &atomos_journal::entry::Entry::new(Priority::Notice, &PRINT_JOB_OVER, &line)
                        .with(&fields),
                );
            });
            self.changed.notify_all();
        }
    }

    /// The jobs created whose document did not come within
    /// [`Patience::incoming`] aborted, and those their owner cancelled
    /// while a document of theirs was kept in vain cancelled: each said.
    fn expired(&self) {
        let incoming = self.patience.incoming;
        let stale: Vec<(i32, bool)> = self
            .held()
            .jobs
            .values()
            .filter(|job| {
                job.state == State::Incoming
                    && !job.is_receiving()
                    && (job.withdrawn || job.created.elapsed() >= incoming)
            })
            .map(|job| (job.id, job.withdrawn))
            .collect();
        for (id, withdrawn) in stale {
            self.ended(
                id,
                if withdrawn {
                    State::Cancelled
                } else {
                    State::Aborted(format!(
                        "its document did not come within {} s of its creation",
                        incoming.as_secs()
                    ))
                },
            );
        }
    }

    fn print_job(
        self: &Arc<Self>,
        asked: &Asked<'_>,
        document: &mut dyn Read,
    ) -> Result<(Status, Vec<Group>), Refusal> {
        let entry = self.printer(asked)?;
        let (job, ignored) = self.judged(asked, &entry)?;
        let id = self.admitted(job)?;
        if let Err(refusal) = self.spool(id, document) {
            self.held().jobs.remove(&id);
            return Err(refusal);
        }
        self.queued(id);
        Ok(self.job_answer(id, &ignored))
    }

    fn validate_job(&self, asked: &Asked<'_>) -> Result<(Status, Vec<Group>), Refusal> {
        let entry = self.printer(asked)?;
        let (_, ignored) = self.judged(asked, &entry)?;
        Ok((
            if ignored.is_empty() {
                Status::OK
            } else {
                status::IGNORED
            },
            unsupported(&ignored),
        ))
    }

    fn create_job(&self, asked: &Asked<'_>) -> Result<(Status, Vec<Group>), Refusal> {
        let entry = self.printer(asked)?;
        let (job, ignored) = self.judged(asked, &entry)?;
        let id = self.admitted(job)?;
        Ok(self.job_answer(id, &ignored))
    }

    fn send_document(
        self: &Arc<Self>,
        asked: &Asked<'_>,
        document: &mut dyn Read,
    ) -> Result<(Status, Vec<Group>), Refusal> {
        let id = self.job_named(asked)?;
        // Its printer's right held to again: it may have been taken since
        // the job was created.
        let printer = self
            .held()
            .jobs
            .get(&id)
            .map_or_default(|job| job.printer.clone());
        let (_, rights) = self.directory()?;
        if !rights.may_print(&asked.account, &printer) {
            return Err(Refusal::new(
                status::FORBIDDEN,
                format!("{} has no right to print to {printer}", asked.account),
            ));
        }
        let state = self.held().jobs.get(&id).map(|job| job.state.clone());
        match state {
            Some(State::Incoming) => {}
            Some(state) if !state.is_over() => {
                return Err(Refusal::new(
                    status::NOT_POSSIBLE,
                    format!("job {id} has its document already"),
                ));
            }
            // Cancelled, aborted as its document did not come in time, or
            // forgotten since.
            _ => {
                return Err(Refusal::new(
                    status::NOT_POSSIBLE,
                    format!("job {id} is over"),
                ));
            }
        }
        let last = asked
            .operation("last-document")
            .and_then(|value| match value {
                Value::Boolean(last) => Some(*last),
                _ => None,
            });
        match last {
            Some(true) => {}
            Some(false) => {
                return Err(Refusal::new(
                    status::DOCUMENTS,
                    "a job of the service holds one document, the last",
                ));
            }
            // RFC 8011 section 4.3.1: Send-Document says whether its
            // document is the last.
            None => {
                return Err(Refusal::new(
                    status::BAD_REQUEST,
                    "the request says not whether its document is the last (last-document)",
                ));
            }
        }
        if let Some(format) = asked.operation("document-format").and_then(Value::string)
            && !format.eq_ignore_ascii_case(PDF)
            && !format.eq_ignore_ascii_case(OCTET_STREAM)
        {
            return Err(Refusal::new(
                status::FORMAT,
                format!("the service prints PDF, and the document is {format}"),
            ));
        }
        self.spool(id, document)?;
        self.queued(id);
        Ok(self.job_answer(id, &[]))
    }

    fn cancel_job(&self, asked: &Asked<'_>) -> Result<(Status, Vec<Group>), Refusal> {
        self.cancel(self.job_named(asked)?)?;
        Ok((Status::OK, Vec::new()))
    }

    /// The job `id` cancelled, where it is not over.
    fn cancel(&self, id: i32) -> Result<(), Refusal> {
        // Judged and acted on under one lock: no worker takes the job up
        // between.
        let mut held = self.held();
        let Some(job) = held.jobs.get_mut(&id).filter(|job| !job.state.is_over()) else {
            return Err(Refusal::new(
                status::NOT_POSSIBLE,
                format!("job {id} is over"),
            ));
        };
        if matches!(
            job.state,
            State::Sending | State::Doubted { .. } | State::Printing { .. }
        ) || job.is_receiving()
        {
            // Its worker cancels it at its printer and ends it, at once;
            // one whose document is being kept ends once it is, so that
            // the room it holds is held until then.
            job.withdrawn = true;
            drop(held);
            self.changed.notify_all();
        } else {
            let over = ending(&mut held, id, State::Cancelled);
            drop(held);
            self.unspooled(id);
            self.announced(over.as_ref());
        }
        Ok(())
    }

    /// Hold-Job (RFC 8011 section 4.3.5, its table 5): a job waiting its
    /// turn held until its owner releases it, one whose document has not
    /// come held once it has; a job held already stays so; one sent or
    /// printed, or over, refused, `client-error-not-possible`. Its
    /// `job-hold-until`, where given: `indefinite` holds it; `no-hold` makes
    /// it a candidate for printing at once -- one its owner held is queued
    /// again, one held for a doubt stays held, as it has a reason besides;
    /// a period the service does not have is ignored, said in the answer,
    /// and the job held until released.
    fn hold_job(self: &Arc<Self>, asked: &Asked<'_>) -> Result<(Status, Vec<Group>), Refusal> {
        let id = self.job_named(asked)?;
        let until = asked.operation("job-hold-until").and_then(Value::string);
        let holding = until != Some(NO_HOLD);
        let ignored: Vec<String> = until
            .filter(|until| !is_held_until(until))
            .map(|_| "job-hold-until".to_owned())
            .into_iter()
            .collect();
        // Judged and moved under one lock: no worker takes the job up
        // between.
        let released = {
            let mut held = self.held();
            let Held { jobs, due, .. } = &mut *held;
            // Over, or forgotten since it was named.
            let Some(job) = jobs.get_mut(&id).filter(|job| !job.state.is_over()) else {
                return Err(Refusal::new(
                    status::NOT_POSSIBLE,
                    format!("job {id} is over"),
                ));
            };
            match &job.state {
                State::Incoming => {
                    job.hold = holding;
                    None
                }
                State::Queued | State::Waiting(_) if holding => {
                    let _ = job.moved(State::Held { doubt: None });
                    due.remove(&id);
                    None
                }
                State::Held { doubt: None } if !holding => {
                    let _ = job.moved(State::Queued);
                    Some(job.printer.clone())
                }
                State::Queued | State::Waiting(_) | State::Held { .. } => None,
                _ => {
                    return Err(Refusal::new(
                        status::NOT_POSSIBLE,
                        format!("job {id} is sent to its printer already"),
                    ));
                }
            }
        };
        match released {
            Some(printer) => self.working(&printer),
            None => self.changed.notify_all(),
        }
        // Answered as Cancel-Job is (RFC 8011 section 4.3.5.2): no job's
        // attributes.
        let status = if ignored.is_empty() {
            Status::OK
        } else {
            status::IGNORED
        };
        Ok((status, unsupported(&ignored)))
    }

    /// Release-Job (RFC 8011 section 4.3.6, its table 6): a held job queued
    /// again, sent whole as a new job -- one held as its printer may have
    /// printed it already printed again, as its owner asks; one whose
    /// document has not come no longer held once it has; another job not
    /// over left as it is; one over refused, `client-error-not-possible`.
    fn release_job(self: &Arc<Self>, asked: &Asked<'_>) -> Result<(Status, Vec<Group>), Refusal> {
        let id = self.job_named(asked)?;
        // Judged and moved under one lock: a job released twice at once is
        // queued once.
        let released = {
            let mut held = self.held();
            let Held { jobs, due, .. } = &mut *held;
            match jobs.get_mut(&id) {
                Some(job) if matches!(job.state, State::Held { .. }) => {
                    let _ = job.moved(State::Queued);
                    job.message = None;
                    // Its end as a job held for a doubt goes: it is sent at
                    // its turn.
                    due.remove(&id);
                    Some(job.printer.clone())
                }
                Some(job) if !job.state.is_over() => {
                    job.hold = false;
                    None
                }
                _ => {
                    return Err(Refusal::new(
                        status::NOT_POSSIBLE,
                        format!("job {id} is over"),
                    ));
                }
            }
        };
        if let Some(printer) = released {
            self.working(&printer);
        }
        // Answered as Cancel-Job is (RFC 8011 section 4.3.6).
        Ok((Status::OK, Vec::new()))
    }

    fn get_job_attributes(&self, asked: &Asked<'_>) -> Result<(Status, Vec<Group>), Refusal> {
        let id = self.job_named(asked)?;
        let (status, groups) = self.job_answer(id, &[]);
        let requested = asked.requested();
        Ok((
            status,
            groups
                .into_iter()
                .map(|group| selected(group, requested.as_deref()))
                .collect(),
        ))
    }

    fn get_jobs(&self, asked: &Asked<'_>) -> (Status, Vec<Group>) {
        let which = asked
            .operation("which-jobs")
            .and_then(Value::string)
            .unwrap_or("not-completed");
        let printer = asked
            .operation("printer-uri")
            .and_then(Value::string)
            .and_then(printer_name)
            .map(str::to_owned);
        // A job's number and URI alone where no attribute is named (RFC
        // 8011 section 4.2.6.1).
        let requested = asked
            .requested()
            .unwrap_or_else(|| vec!["job-id", "job-uri"]);
        // Narrowed, never widened, to the user the request names where it
        // asks for that user's jobs alone (RFC 8011 section 4.2.6.1): the
        // caller is who the kernel says, and sees no other's jobs.
        let named = asked
            .operation("my-jobs")
            .is_some_and(|mine| *mine == Value::Boolean(true))
            .then(|| {
                asked
                    .operation("requesting-user-name")
                    .and_then(Value::string)
            })
            .flatten();
        let held = self.held();
        let groups = held
            .jobs
            .values()
            .filter(|job| job.uid == asked.caller.uid)
            .filter(|job| named.is_none_or(|named| job.account == named))
            .filter(|job| {
                printer
                    .as_ref()
                    .is_none_or(|printer| *printer == job.printer)
            })
            .filter(|job| match which {
                "completed" => job.state.is_over(),
                "all" => true,
                _ => !job.state.is_over(),
            })
            .map(|job| selected(job_group(job, self.started), Some(&requested)))
            .collect();
        (Status::OK, groups)
    }

    fn get_printer_attributes(&self, asked: &Asked<'_>) -> Result<(Status, Vec<Group>), Refusal> {
        let entry = self.printer(asked)?;
        let default = self.default_printer(asked)?;
        let is_default = default.is_some_and(|default| default.name == entry.name);
        Ok((
            Status::OK,
            vec![self.printer_group(&entry, asked, is_default)],
        ))
    }

    /// The caller's default printer: the first device of the directory it
    /// may print to that prints, in the directory's order -- the
    /// configuration's (D-20261224-1400: what a device does is what it
    /// states, and the default is no word of the file).
    fn default_printer(&self, asked: &Asked<'_>) -> Result<Option<Entry>, Refusal> {
        let (printers, rights) = self.directory()?;
        Ok(printers
            .entries()
            .iter()
            .filter(|entry| rights.may_print(&asked.account, &entry.name))
            .find(|entry| self.standing(entry, &asked.account).prints())
            .cloned())
    }

    fn cups_get_default(&self, asked: &Asked<'_>) -> Result<(Status, Vec<Group>), Refusal> {
        let entry = self
            .default_printer(asked)?
            .ok_or_else(|| Refusal::new(status::NOT_FOUND, "there is no default printer"))?;
        Ok((Status::OK, vec![self.printer_group(&entry, asked, true)]))
    }

    /// The devices the caller may print to that are listed: each that
    /// prints, and each whose key is not confirmed yet
    /// ([`Standing::is_listed`]).
    fn cups_get_printers(&self, asked: &Asked<'_>) -> Result<(Status, Vec<Group>), Refusal> {
        let (printers, rights) = self.directory()?;
        let default = self.default_printer(asked)?;
        let groups = printers
            .entries()
            .iter()
            .filter(|entry| rights.may_print(&asked.account, &entry.name))
            .filter(|entry| self.standing(entry, &asked.account).is_listed())
            .map(|entry| {
                let is_default = default
                    .as_ref()
                    .is_some_and(|default| default.name == entry.name);
                self.printer_group(entry, asked, is_default)
            })
            .collect();
        Ok((Status::OK, groups))
    }

    /// The answer to a request about the job `id`: its group, and the
    /// attributes ignored where there are any.
    fn job_answer(&self, id: i32, ignored: &[String]) -> (Status, Vec<Group>) {
        let held = self.held();
        let mut groups = unsupported(ignored);
        groups.extend(held.jobs.get(&id).map(|job| job_group(job, self.started)));
        (
            if ignored.is_empty() {
                Status::OK
            } else {
                status::IGNORED
            },
            groups,
        )
    }

    /// The printer group of `entry`, as the caller asked for it, the
    /// caller's default where `default`.
    fn printer_group(&self, entry: &Entry, asked: &Asked<'_>, default: bool) -> Group {
        let standing = self.standing(entry, &asked.account);
        let queued = self
            .held()
            .jobs
            .values()
            .filter(|job| job.printer == entry.name && !job.state.is_over())
            .count();
        let mut attributes = printer_attributes(entry, &standing, queued, default);
        attributes.extend([
            Attribute::new(
                "printer-up-time",
                vec![Value::Integer(up_time(self.started, Instant::now()))],
            ),
            // How long a job created waits for its document (RFC 8011
            // section 5.4.31).
            Attribute::new(
                "multiple-operation-time-out",
                vec![Value::Integer(
                    i32::try_from(self.patience.incoming.as_secs()).unwrap_or(i32::MAX),
                )],
            ),
            Attribute::new(
                "multiple-operation-time-out-action",
                vec![Value::keyword("abort-job")],
            ),
        ]);
        selected(
            Group {
                tag: Tag::Printer,
                attributes,
            },
            asked.requested().as_deref(),
        )
    }
}

/// The service's up time at `at`, as IPP counts a printer's: seconds since
/// it started at `started`, one at least (RFC 8011 section 5.4.29).
fn up_time(started: Instant, at: Instant) -> i32 {
    i32::try_from(at.saturating_duration_since(started).as_secs())
        .unwrap_or(i32::MAX)
        .max(1)
}

/// `group` held to the attributes `requested` names -- every one where it
/// names a whole kind of them (RFC 8011 section 5.2) or is not given.
fn selected(group: Group, requested: Option<&[&str]>) -> Group {
    let Some(names) = requested.filter(|names| {
        !names.iter().any(|name| {
            matches!(
                *name,
                "all" | "printer-description" | "job-template" | "job-description" | "job-status"
            )
        })
    }) else {
        return group;
    };
    Group {
        tag: group.tag,
        attributes: group
            .attributes
            .into_iter()
            .filter(|attribute| names.contains(&attribute.name.as_str()))
            .collect(),
    }
}

/// What a request asks, and who asks it.
struct Asked<'a> {
    caller: &'a Caller,
    account: String,
    request: &'a Message,
}

impl Asked<'_> {
    /// The attributes the request names in `requested-attributes`, where
    /// it names them.
    fn requested(&self) -> Option<Vec<&str>> {
        self.request
            .group(Tag::Operation)?
            .get("requested-attributes")
            .map(|attribute| attribute.values.iter().filter_map(Value::string).collect())
    }

    /// The first value of the operation attribute `name`.
    fn operation(&self, name: &str) -> Option<&Value> {
        self.request
            .group(Tag::Operation)?
            .get(name)?
            .values
            .first()
    }
}

/// A missing file of the directory read as an empty one: nothing handed to
/// the machine yet is no printer and no right.
fn absent_is_empty(error: std::io::Error) -> Result<String, std::io::Error> {
    if error.kind() == std::io::ErrorKind::NotFound {
        Ok(String::new())
    } else {
        Err(error)
    }
}

/// The printer's name a `printer-uri` names: its path `/printers/<name>`,
/// whatever its scheme and host.
///
/// Read by the path alone, not by atomos-uri's reader of URI references
/// (decision 0366, amended 2026-12-29): a needed difference. CUPS's
/// clients name the local socket as the host, escaped --
/// `ipp://%2Frun%2Fatomos-printd%2Fipp/printers/x` -- a reg-name RFC 3986
/// allows and the one host rule (ruling P4) refuses, and the host is no
/// address here: the request came in on that socket already.
#[must_use]
pub fn printer_name(uri: &str) -> Option<&str> {
    let (_, rest) = uri.split_once("://")?;
    let path = &rest[rest.find('/')?..];
    let name = path.strip_prefix("/printers/")?;
    directory::is_name(name).then_some(name)
}

/// The job's number a `job-uri` names: its path `/jobs/<number>`, read by
/// the path alone as [`printer_name`] reads its, for the same reason.
#[must_use]
pub fn job_number(uri: &str) -> Option<i32> {
    let (_, rest) = uri.split_once("://")?;
    let path = &rest[rest.find('/')?..];
    let number = path.strip_prefix("/jobs/")?;
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse().ok().filter(|number| *number > 0)
}

/// `text` held to IPP's longest text (RFC 8011 section 5.1.2), at a
/// character's boundary.
fn bounded(text: &str) -> String {
    text[..text.floor_char_boundary(atomos_ipp::ticket::LONGEST_NAME)].to_owned()
}

/// A new job's UUID, as `job-uuid` gives it: a `urn:uuid:` URI of a random
/// UUID (RFC 9562 section 5.4).
///
/// # Errors
///
/// [`Unavailable`](atomos_cryptography::random::Unavailable), where the
/// machine produced no randomness.
fn job_uuid() -> Result<String, atomos_cryptography::random::Unavailable> {
    let bytes: [u8; 16] = atomos_cryptography::random::public_array()?;
    Ok(urn(bytes, 4))
}

/// The domain a queue's UUID is named in.
const QUEUE: &str = "atomos-printd queue";

/// The UUID of the service's printer `entry`, a `urn:uuid:` URI: of
/// version 8 (RFC 9562 section 5.8), the first sixteen bytes of the one
/// framed digest of its name and its address, so that a queue is the same
/// printer to its clients on every run and on every machine whose directory
/// names it so -- and another once its name is given to another printer: a
/// client that keeps what it knows of a printer by its UUID (PWG 5100.13)
/// never carries one printer's over to another of the same name. The
/// directory names a printer by its address, not by a UUID of its own.
fn queue_uuid(entry: &Entry) -> String {
    let address = entry.transport.to_string();
    let digest =
        atomos_cryptography::digest::framed(QUEUE, &[entry.name.as_bytes(), address.as_bytes()]);
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    urn(bytes, 8)
}

/// `bytes` as a `urn:uuid:` URI of `version` and variant 10 (RFC 9562
/// section 4).
fn urn(mut bytes: [u8; 16], version: u8) -> String {
    bytes[6] = (bytes[6] & 0x0F) | (version << 4);
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    let hex = atomos_hexadecimal::encode(bytes);
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// A document read, remembering whether a read of it failed.
struct Reading<'a> {
    document: &'a mut dyn Read,
    failed: bool,
}

impl Read for Reading<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
        let read = self.document.read(buffer);
        self.failed |= read.is_err();
        read
    }
}

/// Whether `value` is printable ASCII, as a keyword or a URI holds it
/// (RFC 8011 sections 5.1.4 and 5.1.6): a printer's value that is not --
/// a text where IPP asks a keyword -- is not relayed, so that it keeps no
/// answer from being written.
fn is_printable(value: &str) -> bool {
    value.bytes().all(|byte| (0x20..0x7F).contains(&byte))
}

/// Whether a job in `state` is one its printer's worker has yet to send,
/// to follow, to ask after or to end held, as its worker chooses them
/// (`sending::next`).
fn is_to_send(state: &State) -> bool {
    matches!(
        state,
        State::Queued
            | State::Waiting(_)
            | State::Printing { .. }
            | State::Doubted { .. }
            | State::Held { doubt: Some(_) }
    )
}

/// The job `id` of `held` moved to `state`, where it is not over yet, and
/// no longer due: the job as it ended, where it did.
fn ending(held: &mut Held, id: i32, state: State) -> Option<Job> {
    held.due.remove(&id);
    held.unstarted.remove(&id);
    let job = held.jobs.get_mut(&id)?;
    job.moved(state).ok()?;
    Some(job.clone())
}

/// The oldest jobs over forgotten, past [`KEPT_OVER`].
fn forget_oldest_over(held: &mut Held) {
    let over: Vec<i32> = held
        .jobs
        .values()
        .filter(|job| job.state.is_over())
        .map(|job| job.id)
        .collect();
    for id in over.iter().take(over.len().saturating_sub(KEPT_OVER)) {
        held.jobs.remove(id);
    }
}

/// The ticket `job` is sent to its printer with: for its account, never
/// for what the request said.
#[must_use]
pub fn ticket(job: &Job) -> Ticket {
    Ticket {
        copies: job.copies,
        sides: job.sides.clone(),
        colour_mode: job.colour_mode.clone(),
        media: job.media.clone(),
        ..Ticket::new(&job.name, &job.account, &job.format)
    }
}

/// The Unsupported group of the job attributes `ignored`, where there are
/// any.
fn unsupported(ignored: &[String]) -> Vec<Group> {
    if ignored.is_empty() {
        return Vec::new();
    }
    vec![Group {
        tag: Tag::Unsupported,
        attributes: ignored
            .iter()
            .map(|name| Attribute::new(name, vec![Value::OutOfBand(OutOfBand::Unsupported)]))
            .collect(),
    }]
}

/// The job group of `job`.
/// `job`'s group, its times counted in seconds of the service's up time
/// from `started` (RFC 8011 section 5.3.14).
fn job_group(job: &Job, started: Instant) -> Group {
    let mut attributes = vec![
        Attribute::new("job-id", vec![Value::Integer(job.id)]),
        Attribute::new(
            "job-uri",
            vec![Value::Uri(format!("{HOST}/jobs/{}", job.id))],
        ),
        Attribute::new("job-uuid", vec![Value::Uri(job.uuid.clone())]),
        Attribute::new("job-name", vec![Value::name(&job.name)]),
        Attribute::new("job-originating-user-name", vec![Value::name(&job.account)]),
        Attribute::new(
            "job-printer-uri",
            vec![Value::Uri(format!("{HOST}/printers/{}", job.printer))],
        ),
        Attribute::new("job-state", vec![Value::Enum(job.state.number())]),
        Attribute::new(
            "job-state-reasons",
            vec![Value::keyword(job.state.reason())],
        ),
        Attribute::new(
            "document-format",
            vec![Value::MimeMediaType(job.format.clone())],
        ),
    ];
    let message = match &job.state {
        State::Aborted(why) => Some(why.clone()),
        _ => job.message.clone(),
    };
    if let Some(message) = message {
        attributes.push(Attribute::new(
            "job-state-message",
            vec![Value::text(&bounded(&message))],
        ));
    }
    if let Some(impressions) = job.impressions {
        attributes.push(Attribute::new(
            "job-impressions-completed",
            vec![Value::Integer(impressions)],
        ));
    }
    let time = |at: Option<Instant>| {
        vec![at.map_or(Value::OutOfBand(OutOfBand::NoValue), |at| {
            Value::Integer(up_time(started, at))
        })]
    };
    attributes.extend([
        Attribute::new("time-at-creation", time(Some(job.created))),
        Attribute::new("time-at-processing", time(job.processing)),
        Attribute::new("time-at-completed", time(job.completed)),
        Attribute::new(
            "job-printer-up-time",
            vec![Value::Integer(up_time(started, Instant::now()))],
        ),
    ]);
    Group {
        tag: Tag::Job,
        attributes,
    }
}

/// CUPS's `printer-type` bits (CUPS's Implementation of IPP, `cups_ptype_t`)
/// the service sets.
mod kind {
    /// The printer prints in black.
    pub(super) const BLACK_AND_WHITE: i32 = 0x0004;
    /// The printer prints in colour.
    pub(super) const COLOUR: i32 = 0x0008;
    /// The printer prints on both sides.
    pub(super) const DUPLEX: i32 = 0x0010;
    /// The printer makes copies itself.
    pub(super) const COPIES: i32 = 0x0040;
    /// The printer is the default.
    pub(super) const DEFAULT: i32 = 0x0002_0000;
    /// The printer takes no jobs now.
    pub(super) const REJECTING: i32 = 0x0008_0000;
    /// The printer is not shared with other machines.
    pub(super) const NOT_SHARED: i32 = 0x0020_0000;
}

/// The printer attributes of `entry`, standing as `standing` says, with
/// `queued` jobs not yet over, the caller's default where `default`: what
/// IPP Everywhere's and libcups's clients read, what the printer said of
/// itself among it.
#[must_use]
pub fn printer_attributes(
    entry: &Entry,
    standing: &Standing,
    queued: usize,
    default: bool,
) -> Vec<Attribute> {
    let described = standing.described().map(|described| &described.description);
    // What hinders it, else why printerraster's rule writes no page for it
    // (`printers::Described::unprintable`).
    let message = standing.hindrance().or_else(|| {
        standing
            .described()
            .and_then(Described::unprintable)
            .map(|unprintable| unprintable.to_string())
    });
    let (state, reasons, accepting) = printer_state(standing);
    let printer_type = printer_type(default, described, accepting);
    let uri = format!("{HOST}/printers/{}", entry.name);
    let mut attributes = vec![
        Attribute::new("printer-name", vec![Value::name(&entry.name)]),
        Attribute::new("printer-uri-supported", vec![Value::Uri(uri)]),
        Attribute::new("uri-security-supported", vec![Value::keyword("none")]),
        Attribute::new("uri-authentication-supported", vec![Value::keyword("none")]),
        Attribute::new("auth-info-required", vec![Value::keyword("none")]),
        Attribute::new("printer-uuid", vec![Value::Uri(queue_uuid(entry))]),
        Attribute::new("printer-state", vec![Value::Enum(state)]),
        Attribute::new(
            "printer-state-reasons",
            reasons
                .iter()
                .map(|reason| Value::keyword(reason))
                .collect(),
        ),
        Attribute::new("printer-is-accepting-jobs", vec![Value::Boolean(accepting)]),
        Attribute::new("printer-type", vec![Value::Enum(printer_type)]),
        Attribute::new(
            "queued-job-count",
            vec![Value::Integer(i32::try_from(queued).unwrap_or(i32::MAX))],
        ),
        Attribute::new(
            "document-format-supported",
            vec![
                Value::MimeMediaType(PDF.to_owned()),
                Value::MimeMediaType(OCTET_STREAM.to_owned()),
            ],
        ),
        Attribute::new(
            "document-format-default",
            vec![Value::MimeMediaType(PDF.to_owned())],
        ),
        Attribute::new(
            "operations-supported",
            OPERATIONS
                .iter()
                .map(|code| Value::Enum(i32::from(*code)))
                .collect(),
        ),
        Attribute::new(
            "ipp-versions-supported",
            vec![Value::keyword("1.1"), Value::keyword("2.0")],
        ),
        Attribute::new(
            "charset-configured",
            vec![Value::Charset("utf-8".to_owned())],
        ),
        Attribute::new(
            "charset-supported",
            vec![Value::Charset("utf-8".to_owned())],
        ),
        Attribute::new(
            "natural-language-configured",
            vec![Value::NaturalLanguage("en".to_owned())],
        ),
        Attribute::new(
            "generated-natural-language-supported",
            vec![Value::NaturalLanguage("en".to_owned())],
        ),
        Attribute::new(
            "pdl-override-supported",
            vec![Value::keyword("not-attempted")],
        ),
        Attribute::new("compression-supported", vec![Value::keyword("none")]),
        Attribute::new(
            "multiple-document-jobs-supported",
            vec![Value::Boolean(false)],
        ),
        // RFC 8011 section 4.3.5.1: a printer of Hold-Job holds a job
        // created held, at least indefinitely.
        Attribute::new("job-hold-until-default", vec![Value::keyword(NO_HOLD)]),
        Attribute::new(
            "job-hold-until-supported",
            vec![Value::keyword(NO_HOLD), Value::keyword(INDEFINITE)],
        ),
    ];
    if let Some(message) = message {
        attributes.push(Attribute::new(
            "printer-state-message",
            vec![Value::text(&bounded(&message))],
        ));
    }
    if let Some(description) = described {
        attributes.extend(described_attributes(description));
    }
    attributes
}

/// How a printer standing as `standing` is said: its `printer-state`, its
/// `printer-state-reasons` and whether it takes jobs -- one that does not
/// answer now takes them all the same, and is sent them once it does.
fn printer_state(standing: &Standing) -> (i32, Vec<String>, bool) {
    let described = standing.described().map(|described| &described.description);
    let hindered = standing.hindrance().is_some();
    let unprintable = standing
        .described()
        .and_then(Described::unprintable)
        .is_some();
    // One printerraster's rule writes no page for takes no job either
    // (`Service::judged`): it is never sent the PDF it may take.
    let accepting = (!hindered || matches!(standing, Standing::Unreachable(_))) && !unprintable;
    // A printer hindered is stopped to its callers, as is one that says
    // it is, or one no page is written for; one hindered has said
    // nothing, or nothing that helps.
    let state = match described.map(|description| description.state) {
        Some(atomos_ipp::printer::State::Idle) if !hindered && !unprintable => 3,
        Some(atomos_ipp::printer::State::Processing) if !hindered && !unprintable => 4,
        _ => 5,
    };
    let mut reasons: Vec<String> = described.map_or_default(|description| {
        description
            .reasons
            .iter()
            .filter(|reason| is_printable(reason))
            .cloned()
            .collect()
    });
    if hindered {
        reasons.push("other-error".to_owned());
    }
    if let Some(unprintable) = standing.described().and_then(Described::unprintable) {
        reasons.push(unprintable.reason().to_owned());
    }
    if reasons.is_empty() {
        reasons.push("none".to_owned());
    }
    (state, reasons, accepting)
}

/// CUPS's `printer-type` of a printer, the default where `default`, as
/// `described` says it prints and whether it is `accepting`.
fn printer_type(default: bool, described: Option<&Description>, accepting: bool) -> i32 {
    let mut printer_type = kind::BLACK_AND_WHITE | kind::COPIES | kind::NOT_SHARED;
    let offers = |choices: fn(&Description) -> &[String], wanted: &str| {
        described.is_some_and(|description| {
            choices(description)
                .iter()
                .any(|choice| choice.starts_with(wanted))
        })
    };
    if offers(|description| &description.colour_modes.supported, "color") {
        printer_type |= kind::COLOUR;
    }
    if offers(|description| &description.sides.supported, "two-sided") {
        printer_type |= kind::DUPLEX;
    }
    if default {
        printer_type |= kind::DEFAULT;
    }
    if !accepting {
        printer_type |= kind::REJECTING;
    }
    printer_type
}

/// What the printer said of itself that a client builds a job's choices
/// from.
fn described_attributes(description: &Description) -> Vec<Attribute> {
    let mut attributes = Vec::new();
    let mut text = |name: &str, value: &Option<String>| {
        if let Some(value) = value {
            attributes.push(Attribute::new(name, vec![Value::text(&bounded(value))]));
        }
    };
    text("printer-make-and-model", &description.make_and_model);
    text("printer-info", &description.info);
    text("printer-location", &description.location);
    if let Some(more_info) = description
        .more_info
        .as_ref()
        .filter(|uri| is_printable(uri))
    {
        attributes.push(Attribute::new(
            "printer-more-info",
            vec![Value::Uri(more_info.clone())],
        ));
    }
    for (name, choices) in [
        ("media", &description.media),
        ("sides", &description.sides),
        ("print-color-mode", &description.colour_modes),
    ] {
        let supported: Vec<Value> = choices
            .supported
            .iter()
            .filter(|value| is_printable(value))
            .map(|value| Value::keyword(value))
            .collect();
        if !supported.is_empty() {
            attributes.push(Attribute::new(&format!("{name}-supported"), supported));
        }
        if let Some(default) = choices.default.as_ref().filter(|value| is_printable(value)) {
            attributes.push(Attribute::new(
                &format!("{name}-default"),
                vec![Value::keyword(default)],
            ));
        }
    }
    if let Some((x, y)) = description
        .media
        .default
        .as_deref()
        .and_then(atomos_quantity_notation::paper::read)
        .and_then(|(x, y)| Some((i32::try_from(x).ok()?, i32::try_from(y).ok()?)))
    {
        let dimension = |name: &str, value| Attribute::new(name, vec![Value::Integer(value)]);
        attributes.push(Attribute::new(
            "media-col-default",
            vec![Value::Collection(vec![Attribute::new(
                "media-size",
                vec![Value::Collection(vec![
                    dimension("x-dimension", x),
                    dimension("y-dimension", y),
                ])],
            )])],
        ));
    }
    let (least, most) = description.copies.unwrap_or((1, 1));
    attributes.push(Attribute::new(
        "copies-supported",
        vec![Value::Range(least, most)],
    ));
    attributes.push(Attribute::new("copies-default", vec![Value::Integer(1)]));
    attributes
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::str::FromStr as _;
    use std::sync::mpsc;

    use atomos_cryptography::tls::Fingerprint;
    use atomos_ipp::message::Value;
    use atomos_ipp::printer::{Choices, Description, State};
    use atomos_journal::entry::FieldName;
    use atomos_journal::message::printd::{PRINT_DOCUMENT_NOT_REMOVED, PRINT_JOB_OVER};
    use atomos_journal::{Priority, Recorded, Recording, Sending};

    use super::{
        Places, QUEUE, Service, bounded, job_number, job_uuid, printer_attributes, printer_name,
        queue_uuid,
    };
    use crate::directory::{Entry, Transport};
    use crate::jobs::{self, Job, PATIENCE};
    use crate::outcome;
    use crate::printers::{Described, Standing};

    /// What a service's journal said, heard as it was said on whichever
    /// thread, and kept: each read is everything said so far.
    struct Heard {
        receiver: mpsc::Receiver<Recorded>,
        kept: RefCell<Recording>,
    }

    impl Heard {
        /// A journal for a service, and what it said.
        fn journal() -> (Sending, Self) {
            let (sender, receiver) = mpsc::channel();
            let heard = Self {
                receiver,
                kept: RefCell::default(),
            };
            (Sending(sender), heard)
        }

        /// Everything said so far, in order.
        fn recording(&self) -> Recording {
            let mut kept = self.kept.borrow_mut();
            kept.entries.extend(self.receiver.try_iter());
            kept.clone()
        }
    }

    /// The office printer of the directory.
    fn entry() -> Entry {
        Entry {
            name: "office".to_owned(),
            transport: Transport::Ipps("ipps://10.231.0.20/ipp/print".parse().expect("a URI")),
            key: Some(
                Fingerprint::from_str("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")
                    .expect("a key"),
            ),
        }
    }

    /// A printer's description: in `state`, taking `formats`.
    pub(crate) fn description(state: State, formats: &[&str]) -> Description {
        Description {
            name: "Office".to_owned(),
            make_and_model: Some("Laser 1".to_owned()),
            info: None,
            location: Some("Room 2".to_owned()),
            more_info: Some("https://printer.local/".to_owned()),
            uuid: None,
            state,
            reasons: Vec::new(),
            message: None,
            accepting: true,
            endpoints: Vec::new(),
            versions: vec!["2.0".to_owned()],
            operations: Vec::new(),
            formats: formats.iter().map(|format| (*format).to_owned()).collect(),
            media: Choices::default(),
            sides: Choices {
                supported: vec!["one-sided".to_owned()],
                default: None,
            },
            colour_modes: Choices {
                supported: vec!["monochrome".to_owned()],
                default: Some("monochrome".to_owned()),
            },
            copies: None,
            creation: Vec::new(),
            features: Vec::new(),
            // The types and the resolution `choose` writes a page in.
            pwg_raster: atomos_ipp::printer::PwgRaster {
                types: vec![
                    "black_1".to_owned(),
                    "sgray_8".to_owned(),
                    "srgb_8".to_owned(),
                ],
                resolutions: vec![atomos_ipp::message::Resolution {
                    across: 300,
                    along: 300,
                    unit: 3,
                }],
                sheet_back: None,
            },
            urf: Vec::new(),
        }
    }

    /// The value of `name` among `attributes`.
    fn value<'a>(
        attributes: &'a [atomos_ipp::message::Attribute],
        name: &str,
    ) -> Option<&'a Value> {
        attributes
            .iter()
            .find(|attribute| attribute.name == name)?
            .values
            .first()
    }

    /// Verifies: RFC 8011 section 5.4 and PWG 5100.7 (a printer's pages
    /// and its default medium as a collection, relayed from what it says
    /// of itself). Technique: specification based. Oracle: the values the
    /// description holds, and A4's size in hundredths of a millimetre.
    #[test]
    fn a_printer_s_pages_and_its_default_medium_are_relayed() {
        let mut described = description(State::Idle, &["application/pdf"]);
        described.media = Choices {
            supported: vec!["iso_a4_210x297mm".to_owned()],
            default: Some("iso_a4_210x297mm".to_owned()),
        };
        let standing = Standing::Ready(Box::new(Described {
            uri: "ipps://192.168.1.20:631/ipp/print".to_owned(),
            description: described,
        }));
        let attributes = printer_attributes(&entry(), &standing, 0, false);
        assert_eq!(
            value(&attributes, "printer-more-info"),
            Some(&Value::Uri("https://printer.local/".to_owned()))
        );
        let dimension = |name: &str, value| {
            atomos_ipp::message::Attribute::new(name, vec![Value::Integer(value)])
        };
        assert_eq!(
            value(&attributes, "media-col-default"),
            Some(&Value::Collection(vec![
                atomos_ipp::message::Attribute::new(
                    "media-size",
                    vec![Value::Collection(vec![
                        dimension("x-dimension", 21000),
                        dimension("y-dimension", 29700),
                    ])],
                )
            ]))
        );
        // A medium whose name says no size has no collection said of it.
        let mut described = description(State::Idle, &["application/pdf"]);
        described.media.default = Some("roll_max".to_owned());
        described.more_info = None;
        let standing = Standing::Ready(Box::new(Described {
            uri: "ipps://192.168.1.20:631/ipp/print".to_owned(),
            description: described,
        }));
        let attributes = printer_attributes(&entry(), &standing, 0, false);
        assert_eq!(value(&attributes, "media-col-default"), None);
        assert_eq!(value(&attributes, "printer-more-info"), None);
    }

    /// Verifies: §6 (what a printer says that IPP's types do not hold --
    /// a keyword or a URI beyond printable ASCII -- is passed over, so that
    /// the printer is described still, never answered with an error).
    /// Technique: error guessing -- a letter beyond ASCII, a control
    /// character. Oracle: the values relayed, the others' absence from the
    /// attributes, and the answer encoded.
    #[test]
    fn what_a_printer_says_beyond_ipp_s_types_is_passed_over() {
        let mut described = description(State::Idle, &["application/pdf", "image/pwg-raster"]);
        described.media = Choices {
            supported: vec!["iso_a4_210x297mm".to_owned(), "a4 \u{e4}".to_owned()],
            default: Some("roll\u{7}".to_owned()),
        };
        described.sides = Choices {
            supported: vec!["\u{1b}[2J".to_owned()],
            default: None,
        };
        described.reasons = vec!["toner-low".to_owned(), "jam\n".to_owned()];
        described.more_info = Some("https://printer.local/\u{e4}".to_owned());
        let standing = Standing::Ready(Box::new(Described {
            uri: "ipps://192.168.1.20:631/ipp/print".to_owned(),
            description: described,
        }));
        let attributes = printer_attributes(&entry(), &standing, 0, false);
        let all = |name: &str| {
            attributes
                .iter()
                .find(|attribute| attribute.name == name)
                .map(|attribute| attribute.values.clone())
        };
        assert_eq!(
            all("media-supported"),
            Some(vec![Value::keyword("iso_a4_210x297mm")])
        );
        assert_eq!(all("media-default"), None);
        assert_eq!(all("sides-supported"), None);
        assert_eq!(all("printer-more-info"), None);
        assert_eq!(
            all("printer-state-reasons"),
            Some(vec![Value::keyword("toner-low")])
        );
        let mut answer = atomos_ipp::message::Message::new(0, 1);
        answer.groups.push(atomos_ipp::message::Group {
            tag: atomos_ipp::message::Tag::Printer,
            attributes,
        });
        assert!(answer.bytes().is_ok());
    }

    /// Verifies: CUPS's URIs on its local socket (`ipp://localhost/printers/
    /// <name>`, `.../jobs/<n>`), whatever the scheme and host a client
    /// names. Technique: equivalence partitioning. Oracle: the path.
    #[test]
    fn a_printer_and_a_job_are_named_by_their_uri_s_path() {
        assert_eq!(
            printer_name("ipp://localhost/printers/office"),
            Some("office")
        );
        assert_eq!(
            printer_name("ipp://%2Frun%2Fatomos-printd%2Fipp/printers/lab-2"),
            Some("lab-2")
        );
        assert_eq!(printer_name("ipp://localhost/classes/office"), None);
        assert_eq!(printer_name("ipp://localhost/printers/off%20ice"), None);
        assert_eq!(printer_name("ipp://localhost"), None);
        assert_eq!(printer_name("/printers/office"), None);
        assert_eq!(job_number("ipp://localhost/jobs/12"), Some(12));
        assert_eq!(job_number("ipp://localhost/jobs/0"), None);
        assert_eq!(job_number("ipp://localhost/jobs/"), None);
        assert_eq!(job_number("ipp://localhost/jobs/1x"), None);
        assert_eq!(job_number("ipp://localhost/jobs/99999999999"), None);
        assert_eq!(job_number("ipp://localhost/printers/12"), None);
        assert_eq!(job_number("ipp:localhost"), None);
    }

    /// Verifies: RFC 9562 section 5.4 (a job's UUID, random, of version 4
    /// and variant 10). Technique: specification based. Oracle: the RFC's
    /// layout.
    #[test]
    fn a_job_s_uuid_is_a_random_uuid_of_version_four() {
        let uuid = job_uuid().expect("a UUID");
        let digits = uuid.strip_prefix("urn:uuid:").expect("a URN");
        assert!(is_uuid(digits), "{digits}");
        assert_eq!(&digits[14..15], "4");
        assert!(matches!(&digits[19..20], "8" | "9" | "a" | "b"), "{digits}");
        assert_ne!(job_uuid().expect("a UUID"), uuid);
    }

    /// Whether `uuid` is a UUID in lower case: 32 hexadecimal digits in
    /// groups of 8, 4, 4, 4 and 12, joined by hyphens.
    fn is_uuid(uuid: &str) -> bool {
        let groups: Vec<&str> = uuid.split('-').collect();
        groups.len() == 5
            && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, length)| {
                group.len() == length
                    && group
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
    }

    /// Verifies: RFC 9562 section 5.8, PWG 5100.13 and PWG 5100.14 (a
    /// queue's `printer-uuid`, the same for its name and address on every
    /// run; another for another name, and another once the directory gives
    /// its name to a printer at another address -- the review of
    /// 2026-12-24, finding 5). Technique: specification based, equivalence
    /// classes of the name and the address. Oracle: the RFC's layout, and
    /// the framed digest's first bytes over the name and the address.
    #[test]
    fn a_queue_s_uuid_is_its_name_and_address_s_of_version_eight() {
        let office = queue_uuid(&entry());
        let digits = office.strip_prefix("urn:uuid:").expect("a URN");
        assert!(is_uuid(digits), "{digits}");
        assert_eq!(&digits[14..15], "8");
        assert!(matches!(&digits[19..20], "8" | "9" | "a" | "b"), "{digits}");
        // The same printer on every run, its key confirmed or not.
        assert_eq!(
            queue_uuid(&Entry {
                key: None,
                ..entry()
            }),
            office
        );
        let lab = Entry {
            name: "lab".to_owned(),
            ..entry()
        };
        assert_ne!(queue_uuid(&lab), office);
        // The name given to another printer: another UUID.
        let moved = Entry {
            transport: Transport::Ipps("ipps://10.231.0.21/ipp/print".parse().expect("a URI")),
            ..entry()
        };
        assert_ne!(queue_uuid(&moved), office);
        let digest = atomos_cryptography::digest::framed(
            QUEUE,
            &[b"office", b"ipps://10.231.0.20/ipp/print"],
        );
        assert_eq!(&digits[..8], atomos_hexadecimal::encode(&digest[..4]));
    }

    /// Verifies: RFC 8011 section 5.1.2 (text held to its longest, at a
    /// character's boundary). Technique: boundary value analysis. Oracle:
    /// the length.
    #[test]
    fn a_text_is_cut_at_its_longest_on_a_character_s_boundary() {
        assert_eq!(bounded("short"), "short");
        let long = "\u{e4}".repeat(200);
        let cut = bounded(&long);
        assert!(cut.len() <= atomos_ipp::ticket::LONGEST_NAME);
        assert_eq!(cut.len(), 254);
    }

    /// Verifies: M12.72 and 07-printraster's precondition (how a printer
    /// stands is said to libcups's clients: its state, whether it takes
    /// jobs, CUPS's `printer-type`, and why where it cannot print).
    /// Technique: equivalence partitioning of the standings. Oracle: RFC
    /// 8011's printer states and CUPS's `cups_ptype_t` bits.
    #[test]
    fn a_printer_s_standing_is_said_by_its_state_and_its_type() {
        let ready = |state| {
            Standing::Ready(Box::new(Described {
                uri: "ipps://192.168.1.20:631/ipp/print".to_owned(),
                description: description(state, &["application/pdf", "image/pwg-raster"]),
            }))
        };
        for (state, number) in [
            (State::Idle, 3),
            (State::Processing, 4),
            (State::Stopped, 5),
        ] {
            let attributes = printer_attributes(&entry(), &ready(state), 2, false);
            assert_eq!(
                value(&attributes, "printer-state"),
                Some(&Value::Enum(number))
            );
            assert_eq!(
                value(&attributes, "printer-state-reasons"),
                Some(&Value::keyword("none"))
            );
            assert_eq!(
                value(&attributes, "queued-job-count"),
                Some(&Value::Integer(2))
            );
            // Black and white, copies, not shared.
            assert_eq!(
                value(&attributes, "printer-type"),
                Some(&Value::Enum(0x0020_0044))
            );
            assert_eq!(
                value(&attributes, "copies-supported"),
                Some(&Value::Range(1, 1))
            );
            assert_eq!(
                value(&attributes, "printer-location"),
                Some(&Value::text("Room 2"))
            );
        }
        let raster = Standing::RasterOnly(Box::new(Described {
            uri: "ipps://192.168.1.20:631/ipp/print".to_owned(),
            description: description(State::Idle, &["image/pwg-raster"]),
        }));
        let attributes = printer_attributes(&entry(), &raster, 0, true);
        assert_eq!(value(&attributes, "printer-state"), Some(&Value::Enum(5)));
        assert_eq!(
            value(&attributes, "printer-is-accepting-jobs"),
            Some(&Value::Boolean(false))
        );
        assert_eq!(
            value(&attributes, "printer-state-reasons"),
            Some(&Value::keyword("other-error"))
        );
        // The default, rejecting jobs.
        assert_eq!(
            value(&attributes, "printer-type"),
            Some(&Value::Enum(0x002A_0044))
        );
        for (standing, accepting, said) in [
            (
                Standing::Unreachable("cut".to_owned()),
                true,
                "the printer could not be asked: cut",
            ),
            (
                Standing::Unadmitted {
                    printer: "office".to_owned(),
                    addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
                },
                false,
                "the printer office is at 127.0.0.1, none of which the print service reaches: it reaches printers at addresses of the local networks alone -- never this machine's own, the internet's, or an IPv6 link-local one, whose card a URI cannot name",
            ),
            (
                Standing::KeyChanged {
                    printer: "office".to_owned(),
                    presented: "SHA256:x".to_owned(),
                },
                false,
                "the printer office's identity changed: it shows the key SHA256:x, not the one confirmed for it, and nothing is printed to it until an administrator confirms its key again",
            ),
        ] {
            let attributes = printer_attributes(&entry(), &standing, 0, false);
            assert_eq!(
                value(&attributes, "printer-state"),
                Some(&Value::Enum(5)),
                "{standing:?}"
            );
            assert_eq!(
                value(&attributes, "printer-is-accepting-jobs"),
                Some(&Value::Boolean(accepting)),
                "{standing:?}"
            );
            assert_eq!(
                value(&attributes, "printer-state-message"),
                Some(&Value::text(said))
            );
            assert_eq!(value(&attributes, "printer-make-and-model"), None);
        }
    }

    /// A job of `alice` for the office printer, incoming.
    fn incoming() -> Job {
        Job {
            id: 0,
            uuid: String::new(),
            printer: "office".to_owned(),
            account: "alice".to_owned(),
            uid: 1000,
            name: "Report".to_owned(),
            format: "application/pdf".to_owned(),
            copies: 1,
            sides: None,
            colour_mode: None,
            media: None,
            state: jobs::State::Incoming,
            message: None,
            impressions: None,
            attempts: 0,
            sendings: 0,
            withdrawn: false,
            hold: false,
            created: std::time::Instant::now(),
            processing: None,
            completed: None,
            size: 0,
        }
    }

    /// Verifies: M12.72, REQ-PRINT-123 (a job ends once: its document
    /// removed, its outcome said once; a job cancelled while its document
    /// was kept keeps none and is never queued; a document that cannot be
    /// removed is said; a job not held for a doubt is never ended as one).
    /// Technique: state transition, and fault injection -- a
    /// directory where a document would be. Oracle: the spool, the job's
    /// state and the lines said.
    #[test]
    fn a_job_ends_once_and_keeps_no_document_past_its_end() {
        let directory = tempfile::tempdir().expect("a directory");
        let spool = directory.path().join("jobs");
        std::fs::create_dir(&spool).expect("the spool");
        let (sending, journal) = Heard::journal();
        let service = std::sync::Arc::new(Service::new(
            // No printer is named, and no address admitted.
            Box::new(|_| false),
            Places {
                printers: directory.path().join("printers"),
                rights: directory.path().join("rights"),
                spool: spool.clone(),
                longest: 1024,
                budget: 4096,
            },
            PATIENCE,
            Box::new(sending),
        ));
        // Cancelled while its document was kept: not queued, and the
        // document goes with it.
        let id = service.admitted(incoming()).expect("admitted");
        service.ended(id, jobs::State::Cancelled);
        std::fs::write(service.spooled(id), b"%PDF-").expect("a document kept late");
        service.queued(id);
        assert!(!service.spooled(id).exists());
        assert_eq!(service.jobs()[0].state, jobs::State::Cancelled);
        assert_eq!(service.held().workers.len(), 0, "no worker started");
        assert_eq!(journal.recording().said(), ["print-job-over"]);
        assert_eq!(over(&journal, id), ["canceled"]);
        // A job over, or none, ends no more and says nothing.
        service.ended(id, jobs::State::Completed);
        service.ended(99, jobs::State::Completed);
        assert_eq!(journal.recording().said(), ["print-job-over"]);
        // A document that cannot be removed is said, and the job ends.
        let other = service.admitted(incoming()).expect("admitted");
        std::fs::create_dir(service.spooled(other)).expect("a directory in its place");
        service.ended(other, jobs::State::Cancelled);
        let recording = journal.recording();
        assert_eq!(
            recording.said(),
            [
                "print-job-over",
                "print-document-not-removed",
                "print-job-over"
            ]
        );
        let kept = recording.of(&PRINT_DOCUMENT_NOT_REMOVED);
        assert_eq!(kept[0].priority, Priority::Warning);
        assert!(
            kept[0].text.contains(&format!(" {other} ")),
            "{recording:?}"
        );
        assert_eq!(over(&journal, other), ["canceled"]);
        // A job not held for a doubt -- released, dropped or never held --
        // is left as it is when its end as one is due: nothing said.
        let kept = service.admitted(incoming()).expect("admitted");
        service.unreleased(kept);
        assert_eq!(
            service.held().jobs.get(&kept).map(|job| job.state.clone()),
            Some(jobs::State::Incoming)
        );
        assert_eq!(journal.recording().said().len(), 3);
    }

    /// The final states of the outcomes `journal` holds of the job `id`,
    /// by their fields, each said at the notice level.
    fn over(journal: &Heard, id: i32) -> Vec<String> {
        let field = |entry: &Recorded, name: &FieldName| {
            entry
                .fields
                .iter()
                .find(|(field, _)| field == name.word())
                .map(|(_, value)| value.clone())
        };
        journal
            .recording()
            .of(&PRINT_JOB_OVER)
            .into_iter()
            .filter(|entry| field(entry, &outcome::JOB) == Some(id.to_string()))
            .map(|entry| {
                assert_eq!(entry.priority, Priority::Notice, "{entry:?}");
                field(entry, &outcome::STATE).unwrap_or_default()
            })
            .collect()
    }

    /// Verifies: M12.72 (a job whose document is being kept is neither
    /// aborted for its time nor ended by a cancel until the document is
    /// kept or refused: the room it holds is held until then; cancelled,
    /// it then ends cancelled, its document removed). Technique: state
    /// transition, the cancel and the expiry made while the document is
    /// read. Oracle: the job's state at each step, the spool and the
    /// outcome lines.
    #[test]
    fn a_job_receiving_its_document_ends_only_once_the_document_is_kept() {
        /// PDF's header; then, as the service waits for the rest, its time
        /// is up and its owner cancels it; then the end or a failure.
        struct Slow {
            service: std::sync::Arc<Service>,
            id: i32,
            reads: u32,
            fails: bool,
        }
        impl std::io::Read for Slow {
            fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
                self.reads += 1;
                match self.reads {
                    1 => {
                        buffer[..5].copy_from_slice(b"%PDF-");
                        Ok(5)
                    }
                    2 => {
                        assert!(!self.service.is_idle(), "the job holds the service");
                        assert_eq!(self.service.cancel(self.id), Ok(()));
                        let job = self
                            .service
                            .jobs()
                            .into_iter()
                            .find(|job| job.id == self.id);
                        assert_eq!(
                            job.map(|job| (job.state, job.withdrawn)),
                            Some((jobs::State::Incoming, true))
                        );
                        buffer[0] = b'1';
                        Ok(1)
                    }
                    _ if self.fails => Err(std::io::Error::other("the caller went")),
                    _ => Ok(0),
                }
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let spool = directory.path().join("jobs");
        std::fs::create_dir(&spool).expect("the spool");
        let (sending, journal) = Heard::journal();
        let service = std::sync::Arc::new(Service::new(
            Box::new(|_| false),
            Places {
                printers: directory.path().join("printers"),
                rights: directory.path().join("rights"),
                spool,
                longest: 1024,
                budget: 4096,
            },
            // Every job created is past its time at once.
            jobs::Patience {
                incoming: std::time::Duration::ZERO,
                ..PATIENCE
            },
            Box::new(sending),
        ));
        // Kept: then queued, it ends cancelled, its document gone.
        let id = service.admitted(incoming()).expect("admitted");
        let mut slow = Slow {
            service: std::sync::Arc::clone(&service),
            id,
            reads: 0,
            fails: false,
        };
        assert_eq!(service.spool(id, &mut slow), Ok(()));
        service.queued(id);
        assert_eq!(service.jobs()[0].state, jobs::State::Cancelled);
        assert!(!service.spooled(id).exists());
        // Refused: the next look at the jobs ends it cancelled.
        let other = service.admitted(incoming()).expect("admitted");
        let mut slow = Slow {
            service: std::sync::Arc::clone(&service),
            id: other,
            reads: 0,
            fails: true,
        };
        assert!(service.spool(other, &mut slow).is_err());
        assert!(service.is_idle());
        let ended = service.jobs();
        assert_eq!(
            ended
                .iter()
                .find(|job| job.id == other)
                .map(|job| &job.state),
            Some(&jobs::State::Cancelled)
        );
        assert_eq!(
            journal.recording().said(),
            ["print-job-over", "print-job-over"]
        );
        assert_eq!(over(&journal, id), ["canceled"]);
        assert_eq!(over(&journal, other), ["canceled"]);
    }

    /// Verifies: §6 (a document that breaks off as it is read is the
    /// caller's fault: refused, kept nowhere, said as no error of the
    /// service's). Technique: fault injection -- a reader failing after
    /// PDF's header. Oracle: RFC 8011's client-error-bad-request, the
    /// spool, and the journal.
    #[test]
    fn a_document_that_breaks_off_is_refused_as_the_caller_s() {
        /// PDF's header, then a failure.
        struct Broken(bool);
        impl std::io::Read for Broken {
            fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(std::io::Error::other("the caller went"));
                }
                buffer[..5].copy_from_slice(b"%PDF-");
                Ok(5)
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let spool = directory.path().join("jobs");
        std::fs::create_dir(&spool).expect("the spool");
        let (sending, journal) = Heard::journal();
        let service = Service::new(
            Box::new(|_| false),
            Places {
                printers: directory.path().join("printers"),
                rights: directory.path().join("rights"),
                spool,
                longest: 1024,
                budget: 4096,
            },
            PATIENCE,
            Box::new(sending),
        );
        let id = service.admitted(incoming()).expect("admitted");
        let refusal = service.spool(id, &mut Broken(false)).expect_err("refused");
        assert_eq!(
            (refusal.status, refusal.message.as_str()),
            (
                super::status::BAD_REQUEST,
                "the document could not be read: the caller went"
            )
        );
        assert!(!service.spooled(id).exists());
        assert_eq!(service.jobs()[0].size, 0);
        assert_eq!(journal.recording(), Recording::default());
    }
}
