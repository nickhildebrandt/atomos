// SPDX-License-Identifier: Apache-2.0

//! Where a program's entries go: a [`Journal`]. The process's own is one
//! [`System`], reached by [`say`], [`record`] or [`Process`], which speaks
//! journald's native protocol where the program's standard error is
//! journald's stream -- a service's, an app's the session started -- and
//! writes text on standard error where it is not, as when a person runs the
//! program at a terminal; a test hands a program any [`std::io::Write`],
//! which takes the entries as text.
//!
//! On journald's stream, the process's journal follows what the process
//! told its service manager ([`crate::life`]): an entry goes by the native
//! protocol until the process tells it stops (`STOPPING=1`), and as text on
//! the stream from then on, where journald keeps its unit though the
//! process has ended -- an entry of the catalogue with its message's name
//! before the text, as the stream carries one (decision 0256 as amended
//! 2026-12-25); an entry with fields of its own always goes by the native
//! protocol, which alone carries them.
//! A program whose confinement holds no socket ([`keep_the_stream`])
//! writes every entry there all its life.
//! A test whose program says through the
//! process's journal -- an app's window, in the test's own process -- gives
//! that journal another place first ([`say_to`]), and asks it what was said.
//!
//! **Debug entries go to the record, and never wait.** Where the process's
//! detail is debug ([`crate::detail`]), its debug entries go to the
//! diagnostic record, journald's namespace `atomos-record` ([`RECORD`]),
//! and everything at info and above to the main journal, whose security
//! evidence our detail never pushes out (decision 0352). A debug entry is
//! sent without waiting: where journald is behind, it is left out and
//! counted, and the count is said as [`ENTRIES_NOT_WAITED_FOR`] once a send
//! goes through again; an entry at info and above waits, as decision 0256
//! §1 says. Where the record's socket is not there -- a machine whose image
//! raises no detail, where systemd's `RestartMode=debug` asked for one run
//! at debug -- debug entries go to the main journal, still without waiting.
//! A thread that must never wait on journald -- the compositor's frame
//! thread, whose deadline is a frame -- keeps a journal of its own,
//! [`System::unwaiting`], whose every send is made without waiting.
//!
//! `JOURNAL_STREAM` is how systemd tells a program that its standard error
//! is the journal (`systemd.exec(5)`): the device and inode of the stream,
//! which the program compares with its own standard error's, so that a
//! program whose standard error was handed elsewhere does not write past it
//! into the journal. Where journald's socket cannot be reached -- a unit
//! without `AF_UNIX`, or one whose root does not hold `/run/systemd` -- the
//! entry is written as text, which the stream takes with its priority.

use std::fmt::Display;
use std::io::{self, Write};
use std::os::fd::AsFd as _;
use std::os::linux::fs::MetadataExt as _;
use std::os::unix::net::UnixDatagram;
use std::panic::Location;
use std::path::Path;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Instant;

use crate::Priority;
use crate::detail::{self, Detail};
use crate::entry::{Entry, FieldName, Place};
use crate::field::{Field, Technical};
use crate::life::Life;
use crate::limit::{LeftOut, Limiter, Line};
use crate::message::Message;
use crate::message::journal::{DETAIL_RAISED, ENTRIES_LEFT_OUT, ENTRIES_NOT_WAITED_FOR};

/// The socket journald takes native entries on.
pub const SOCKET: &str = "/run/systemd/journal/socket";

/// The socket of the diagnostic record, journald's namespace
/// `atomos-record` (`systemd-journald.service(8)`, "Journal namespaces"),
/// which takes the debug entries of a machine whose image raises their
/// detail (decision 0352).
pub const RECORD: &str = "/run/systemd/journal.atomos-record/socket";

/// The variable systemd names a process's stream to journald in -- the
/// device and inode of its standard error, `<device>:<inode>` -- so that
/// it may say its entries by journald's native protocol instead
/// (`systemd.exec(5)`). A unit whose processes end by themselves withholds
/// it (`UnsetEnvironment=`), and its program keeps the stream, whose unit
/// journald knows as the stream is opened: a datagram's unit journald
/// learns from its sender's `/proc`, which a process that has ended no
/// longer has (decision 0256 as amended 2026-12-26).
pub const STREAM: &str = "JOURNAL_STREAM";

/// The field an [`ENTRIES_LEFT_OUT`] entry counts in.
const LEFT_OUT: FieldName = FieldName::new("ATOMOS_LEFT_OUT");

/// The day a process's raised detail ends, as [`DETAIL_RAISED`] says it.
const EXPIRES: FieldName = FieldName::new("ATOMOS_DIAGNOSTICS_EXPIRES");

/// Where a program's entries go.
pub trait Journal {
    /// Says `entry`.
    fn record(&mut self, entry: &Entry<'_>);

    /// How much it says: the process's detail ([`detail::process`]), or
    /// one of its own ([`Detailed`]). [`debug_to`] makes a debug line's
    /// fields only where it is debug.
    fn detail(&self) -> Detail {
        detail::process()
    }
}

/// A journal said into at a detail of its own rather than the process's:
/// what a test hands a program's code to read the debug lines it says, at
/// debug, or to see that it says none, at normal. Its entries at a
/// priority the detail does not admit are said nowhere.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Detailed<J> {
    /// Where its entries go.
    pub journal: J,
    /// How much it says.
    pub detail: Detail,
}

impl<J: Journal> Journal for Detailed<J> {
    fn record(&mut self, entry: &Entry<'_>) {
        if self.detail.admits(entry.priority) {
            self.journal.record(entry);
        }
    }

    fn detail(&self) -> Detail {
        self.detail
    }
}

impl dyn Journal + '_ {
    /// Says `text`, an instance of the catalogue's `message`, at `priority`,
    /// from the line that calls it: how a program that hands its journal
    /// through its code says an entry (CONTRIBUTING §5d rule 27), as
    /// [`say`] does for the process.
    #[track_caller]
    pub fn say(&mut self, priority: Priority, message: &'static Message, text: impl Display) {
        let text = text.to_string();
        self.record(&Entry::new(priority, message, &text));
    }
}

impl dyn Journal + Send + '_ {
    /// The one `say` of a journal threads share, under their lock: the
    /// `say` of a `dyn Journal`, which a `dyn Journal + Send` is not, as
    /// it is.
    #[track_caller]
    pub fn say(&mut self, priority: Priority, message: &'static Message, text: impl Display) {
        let journal: &mut dyn Journal = self;
        journal.say(priority, message, text);
    }
}

/// A stream takes an entry as text: [`Entry::text`], handed over whole by
/// one `write_all`. That is one `write(2)` wherever the stream takes it
/// whole: journald's stream, an `AF_UNIX` stream socket, for an entry that
/// fits one of the socket's buffers, as a program's line does; a pipe up
/// to `PIPE_BUF`; a file with room. So on a stream two processes write, a
/// program and the helper it starts on its own standard error, no line of
/// the other's comes between an entry's priority, its text and its end.
/// Where the stream is gone, there is nobody to tell.
impl<W: Write + ?Sized> Journal for W {
    fn record(&mut self, entry: &Entry<'_>) {
        let _ = self.write_all(entry.text().as_bytes());
    }
}

/// The stream: the process's standard error, as a [`Journal`] -- each entry
/// as its [text](Entry::text), which journald takes with its priority where
/// the stream is its own, and a person reads at a terminal.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stream;

impl Journal for Stream {
    #[expect(
        clippy::disallowed_methods,
        reason = "the journal's text where journald does not take it goes to standard error, which the unit that runs the program reads: the one place a program inside an image speaks (decision 0256, CONTRIBUTING.md §6b)"
    )]
    fn record(&mut self, entry: &Entry<'_>) {
        std::io::stderr().lock().record(entry);
    }
}

/// The journal of the process: journald's, by its native protocol, where
/// standard error is journald's stream; standard error where it is not, or
/// the place a test gave it ([`say_to`]). Each line of the source says at
/// most its share ([`crate::limit`]).
pub struct System {
    /// journald's socket, connected, where entries go to it.
    native: Option<UnixDatagram>,
    /// The life the journal follows, the process's own: an entry without
    /// fields of its own goes to the socket until it stops. None for a journal sent to a socket
    /// its caller named ([`System::to`]), which takes them all.
    life: Option<&'static Life>,
    /// Where debug entries go without waiting: the record's socket, or the
    /// main journal's where the record has none; connected, and never
    /// blocking. None where the detail is normal or no journald listens.
    record: Option<UnixDatagram>,
    /// The main journal's socket, connected and never blocking, where what
    /// the record left out is counted: made with the record, so that its
    /// count waits for nothing either.
    counts: Option<UnixDatagram>,
    /// Whether an entry at info and above waits for journald: false for a
    /// thread that must never wait ([`System::unwaiting`]).
    waits: bool,
    /// How much the journal says.
    detail: Detail,
    /// Whether its detail is the process's, which ends on its day
    /// ([`detail::process`]), rather than one a test gave it.
    of_the_process: bool,
    /// Entries left out that journald did not take at once, not yet said: on the
    /// main journal's way, and on the record's.
    behind: [u64; 2],
    /// `SYSLOG_IDENTIFIER`: the program's name.
    identifier: String,
    /// What each line said.
    limiter: Limiter,
    /// Where an entry goes that journald does not take: [`Stream`],
    /// or the journal a test gave the process.
    stream: Box<dyn Journal + Send>,
}

impl std::fmt::Debug for System {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("System")
            .field("native", &self.native)
            .field("life", &self.life)
            .field("record", &self.record)
            .field("counts", &self.counts)
            .field("waits", &self.waits)
            .field("detail", &self.detail)
            .field("of_the_process", &self.of_the_process)
            .field("behind", &self.behind)
            .field("identifier", &self.identifier)
            .field("limiter", &self.limiter)
            .finish_non_exhaustive()
    }
}

impl System {
    /// The process's journal, as its environment and standard error say,
    /// following the life the process tells ([`crate::life::PROCESS`]).
    fn of_the_process() -> Self {
        let named = std::env::var(STREAM).ok();
        Self {
            life: Some(&crate::life::PROCESS),
            of_the_process: true,
            ..Self::over(
                native(named.as_deref(), Path::new(SOCKET)),
                program(),
                Box::new(Stream),
            )
            .at(detail::process(), Path::new(RECORD), Path::new(SOCKET))
        }
    }

    /// The journal, having said into the record, where its detail is
    /// debug, that the program says its debug entries
    /// ([`DETAIL_RAISED`]), with the day they end where one is named
    /// ([`detail::EXPIRES`], `expires`): once a process, as the process's
    /// journal is made -- the line every raised program says, which shows
    /// that its debug reaches the record from inside its unit.
    fn announced(mut self, expires: Option<&str>) -> Self {
        if self.record.is_some() {
            let fields: Vec<Field> = expires
                .map(|day| Field::new(EXPIRES, &Technical(day)))
                .into_iter()
                .collect();
            self.write(
                &Entry::new(
                    crate::DEBUG,
                    &DETAIL_RAISED,
                    "this program says its debug entries",
                )
                .with(&fields),
            );
        }
        self
    }

    /// The journal of a thread that must never wait on journald -- the
    /// compositor's frame thread, whose deadline is a frame: a journal of
    /// its own, as the process's environment and standard error say, whose
    /// every send is made without waiting. What journald is too far behind
    /// to take is left out and counted, and the count said once a send goes
    /// through again ([`ENTRIES_NOT_WAITED_FOR`]). Its own, so that no
    /// other thread's send that waits holds it, and chosen at the thread's
    /// start, so that the thread has one journal.
    #[must_use]
    pub fn unwaiting() -> Self {
        let mut journal = Self::of_the_process();
        journal.unwait();
        journal
    }

    /// Makes every send of the journal one that does not wait. A socket
    /// that cannot be made so is let go: its entries go to the stream.
    fn unwait(&mut self) {
        self.waits = false;
        self.native = self
            .native
            .take()
            .filter(|socket| socket.set_nonblocking(true).is_ok());
    }

    /// A journal that sends to `socket` as `identifier`.
    ///
    /// # Errors
    ///
    /// Where `socket` takes no datagram.
    pub fn to(socket: &Path, identifier: &str) -> Result<Self, io::Error> {
        Ok(Self::over(
            Some(connected(socket)?),
            identifier.to_owned(),
            Box::new(Stream),
        ))
    }

    /// A journal at debug detail that sends to `socket` as `identifier`,
    /// its debug entries without waiting to `record`, or to `socket` where
    /// `record` takes none.
    ///
    /// # Errors
    ///
    /// Where `socket` takes no datagram.
    pub fn recording(socket: &Path, record: &Path, identifier: &str) -> Result<Self, io::Error> {
        Ok(Self::to(socket, identifier)?.at(Detail::Debug, record, socket))
    }

    fn over(
        native: Option<UnixDatagram>,
        identifier: String,
        stream: Box<dyn Journal + Send>,
    ) -> Self {
        Self {
            native,
            life: None,
            record: None,
            counts: None,
            waits: true,
            detail: Detail::Normal,
            of_the_process: false,
            behind: [0; 2],
            identifier,
            limiter: Limiter::default(),
            stream,
        }
    }

    /// The journal at `detail`: at debug, where it reaches journald, its
    /// debug entries sent without waiting to `record`, or to `main` where
    /// `record` takes none.
    fn at(self, detail: Detail, record: &Path, main: &Path) -> Self {
        let record = (detail == Detail::Debug && self.native.is_some())
            .then(|| unwaiting(record).or_else(|_| unwaiting(main)).ok())
            .flatten();
        let counts = record.as_ref().and_then(|_| unwaiting(main).ok());
        Self {
            record,
            counts,
            detail,
            ..self
        }
    }

    /// Says `entry` to journald, or where it does not go there, to its
    /// stream: a debug entry to the record without waiting where the
    /// journal has one, every entry without waiting where the journal
    /// never waits. An entry the stream carries whole -- one without fields of
    /// its own, its message named before its text -- goes to the stream
    /// once the process stops, so that journald keeps its unit though the
    /// process ends at once.
    fn write(&mut self, entry: &Entry<'_>) {
        let whole_on_the_stream = entry.fields.is_empty();
        if entry.priority == crate::DEBUG && self.record.is_some() {
            self.send_unwaiting(Way::Record, entry);
            return;
        }
        if self.native.is_some() && !self.waits {
            self.send_unwaiting(Way::Main, entry);
            return;
        }
        if let Some(socket) = &self.native
            && !(whole_on_the_stream && self.life.is_some_and(Life::stopping))
            && socket.send(&entry.native(&self.identifier)).is_ok()
        {
            return;
        }
        self.stream.record(entry);
    }

    /// Sends `entry` by `way` without waiting; what does not go through is
    /// counted. Once that way takes an entry again, the count of what it
    /// left out goes to the main journal, a warning, whichever way left
    /// them out -- one warning for a run of entries left out, never one
    /// for each. Never the stream, which waits.
    fn send_unwaiting(&mut self, way: Way, entry: &Entry<'_>) {
        if !self.sent(way, entry) {
            self.behind[way as usize] += 1;
            return;
        }
        let behind = self.behind[way as usize];
        if behind == 0 {
            return;
        }
        let count = [Field::new(LEFT_OUT, &behind)];
        let counted = Entry::new(
            Priority::Warning,
            &ENTRIES_NOT_WAITED_FOR,
            "entries were left out because journald did not take them at once, \
             and a sender that does not wait counted them",
        )
        .with(&count);
        // Without waiting: by the main journal's own socket where this
        // journal never waits, by the one kept for counts where it does.
        let socket = if self.waits {
            &self.counts
        } else {
            &self.native
        };
        if socket
            .as_ref()
            .is_some_and(|socket| socket.send(&counted.native(&self.identifier)).is_ok())
        {
            self.behind[way as usize] = 0;
        }
    }

    /// Whether `entry` went by `way`, without waiting.
    fn sent(&self, way: Way, entry: &Entry<'_>) -> bool {
        self.sent_by(way, entry).is_ok()
    }

    /// `entry` sent to journald by `way`, as the socket sends: what the
    /// kernel said of it.
    fn sent_by(&self, way: Way, entry: &Entry<'_>) -> Result<(), io::Error> {
        let socket = match way {
            Way::Main => &self.native,
            Way::Record => &self.record,
        };
        socket
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?
            .send(&entry.native(&self.identifier))
            .map(|_| ())
    }

    /// Sends `entry` to journald, one datagram, and says whether it went:
    /// for a program that must know -- a crash handler whose report is its
    /// last word, a harness that records a claim -- where [`Journal::record`]
    /// says it wherever it can and returns nothing. A debug entry goes to
    /// the record where the journal has one. Neither the line's share
    /// ([`crate::limit`]) nor the stream: what did not go is the caller's
    /// to say elsewhere.
    ///
    /// # Errors
    ///
    /// Where no journald's socket is connected (`NotConnected`), or the
    /// kernel refused the datagram: journald not listening, its queue full
    /// for a journal that does not wait, the entry larger than a datagram.
    pub fn send(&self, entry: &Entry<'_>) -> Result<(), io::Error> {
        let way = if entry.priority == crate::DEBUG && self.record.is_some() {
            Way::Record
        } else {
            Way::Main
        };
        self.sent_by(way, entry)
    }

    /// How many entries were left out by `way` that journald did not take,
    /// and not yet said.
    #[cfg(test)]
    fn behind(&self, way: Way) -> u64 {
        self.behind[way as usize]
    }
}

/// A way an entry goes to journald without waiting.
#[derive(Debug, Clone, Copy)]
enum Way {
    /// The main journal's socket.
    Main = 0,
    /// The record's, or the main journal's where the record has none.
    Record = 1,
}

impl Journal for System {
    fn record(&mut self, entry: &Entry<'_>) {
        self.record_at(entry, Instant::now());
    }

    fn detail(&self) -> Detail {
        // The process's ends on its day, whenever it was made.
        if self.of_the_process && self.detail == Detail::Debug {
            detail::process()
        } else {
            self.detail
        }
    }
}

impl System {
    /// Says `entry` as said at `now`: first what lines left out in an
    /// interval that is over, then the entry, if its line has not said its
    /// share. An audit record is said whole, and counts toward no share.
    fn record_at(&mut self, entry: &Entry<'_>, now: Instant) {
        // The detail as it is now, the process's ended on its day: an
        // entry at debug made without `debug` -- a connection's end, a
        // library's message -- is held to the day as a debug line is.
        if !Journal::detail(self).admits(entry.priority) {
            return;
        }
        if entry.audit {
            self.write(entry);
            return;
        }
        let (admitted, ended) = self
            .limiter
            .admit(Line::of(&entry.place, entry.message), now);
        for left_out in ended {
            self.write_left_out(&left_out);
        }
        if admitted {
            self.write(entry);
        }
    }

    /// Says what `left_out` counts, at the line that said too much.
    fn write_left_out(&mut self, left_out: &LeftOut) {
        let text = format!(
            "{} entries of {} were left out in {} s, beyond the {} a line says",
            left_out.count,
            left_out.line,
            left_out.within.as_secs(),
            crate::limit::BURST,
        );
        let count = [Field::new(LEFT_OUT, &left_out.count)];
        self.write(&Entry {
            priority: Priority::Warning,
            message: &text,
            identity: Some(&ENTRIES_LEFT_OUT),
            fields: &count,
            place: left_out.line.place(),
            audit: false,
        });
    }
}

/// journald's socket at `socket`, connected, where the stream `named`
/// (`JOURNAL_STREAM`) is this process's standard error and the socket takes
/// a datagram.
fn native(named: Option<&str>, socket: &Path) -> Option<UnixDatagram> {
    if !stream_is_the_journal(named) {
        return None;
    }
    connected(socket).ok()
}

/// A datagram socket connected to `path`.
fn connected(path: &Path) -> Result<UnixDatagram, io::Error> {
    let socket = UnixDatagram::unbound()?;
    socket.connect(path)?;
    Ok(socket)
}

/// A datagram socket connected to `path` whose sends never wait.
fn unwaiting(path: &Path) -> Result<UnixDatagram, io::Error> {
    let socket = connected(path)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Whether the stream `JOURNAL_STREAM` names, `<device>:<inode>`, is this
/// process's standard error.
#[expect(
    clippy::disallowed_methods,
    reason = "standard error's descriptor compared with the stream JOURNAL_STREAM names, so that the journal knows where its entries go; nothing is written (decision 0256)"
)]
fn stream_is_the_journal(named: Option<&str>) -> bool {
    let Some((device, inode)) = named.and_then(|named| named.split_once(':')) else {
        return false;
    };
    let (Ok(device), Ok(inode)) = (device.parse::<u64>(), inode.parse::<u64>()) else {
        return false;
    };
    io::stderr()
        .as_fd()
        .try_clone_to_owned()
        .and_then(|descriptor| std::fs::File::from(descriptor).metadata())
        .is_ok_and(|metadata| metadata.st_dev() == device && metadata.st_ino() == inode)
}

/// The program's name, as it was started.
fn program() -> String {
    std::env::args_os()
        .next()
        .as_deref()
        .and_then(|program| Path::new(program).file_name())
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
}

/// The process's journal, made at its first entry or by [`keep_the_stream`].
static PROCESS: OnceLock<Mutex<System>> = OnceLock::new();

/// The process's journal, made at its first entry.
fn process() -> &'static Mutex<System> {
    PROCESS.get_or_init(|| Mutex::new(System::of_the_process().announced(expires().as_deref())))
}

/// The day the process's raised detail ends, as the build wrote it beside
/// systemd's signal.
fn expires() -> Option<String> {
    std::env::var(detail::EXPIRES).ok()
}

/// Makes the process's journal its standard error, as text, which journald
/// takes with each line's priority, whatever [`STREAM`] says. Called first
/// in `main`; false where the process's journal was made before. For a
/// process whose own confinement holds no call of a socket's (decision
/// 0139) -- the network manager's engine -- which its filter would end at
/// its first entry, were it to open journald's socket.
///
/// Where the stream is kept for what a unit is -- its processes end by
/// themselves, or what they say reaches the console as well -- the unit
/// withholds [`STREAM`], and the program needs nothing of this: the one
/// place that decides it is the unit builder (`atomos-modules`, decision
/// 0256 as amended 2026-12-26). Every other program's journal takes the
/// stream for each entry without fields of its own from when it tells its
/// service manager it stops (`STOPPING=1`, which [`crate::notify::last_words`] tells before a
/// last line).
pub fn keep_the_stream() -> bool {
    PROCESS
        .set(Mutex::new(System {
            of_the_process: true,
            ..System::over(None, program(), Box::new(Stream)).at(
                detail::process(),
                Path::new(RECORD),
                Path::new(SOCKET),
            )
        }))
        .is_ok()
}

/// Makes `journal` the place of the process's journal: every entry the
/// process says goes to it, under each line's limit, and none to journald
/// or standard error. Called first in a test's process whose code says
/// through the process's journal -- an app's window tests, which run the
/// app in the test's own process (`atomos-desktop-testkit`'s journal) --
/// so that the test asks what was said; false where the process's journal
/// was made before.
pub fn say_to(journal: impl Journal + Send + 'static) -> bool {
    PROCESS
        .set(Mutex::new(System::over(None, program(), Box::new(journal))))
        .is_ok()
}

/// The process's journal, as a [`Journal`] a program hands through its
/// code: every entry to the one [`System`] of the process, so that a program
/// has one journal, one socket and one limit however many parts say.
#[derive(Debug, Clone, Copy, Default)]
pub struct Process;

impl Journal for Process {
    fn record(&mut self, entry: &Entry<'_>) {
        record(entry);
    }
}

/// Sends `entry` to journald by the process's journal, and says whether
/// it went ([`System::send`]).
///
/// # Errors
///
/// As [`System::send`].
pub fn send(entry: &Entry<'_>) -> Result<(), io::Error> {
    process()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .send(entry)
}

/// Says `entry` in the process's journal.
pub fn record(entry: &Entry<'_>) {
    process()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .record(entry);
}

/// Says `text`, an instance of the catalogue's `message`, at `priority` in
/// the process's journal, from the line that calls it: how every program
/// says an entry (CONTRIBUTING §5d rule 27).
#[track_caller]
pub fn say(priority: Priority, message: &'static Message, text: impl Display) {
    let text = text.to_string();
    record(&Entry::new(priority, message, &text));
}

/// Says the error of `outcome`, an instance of the catalogue's `message`, at
/// `priority` in the process's journal, after `what` failed ([`failure`]); a
/// success says nothing. For a call whose failure the program only reports
/// -- a thread not started, a setting not written, an action gone -- and
/// that no test can make fail on a working machine: the one arm every such
/// caller shares.
#[track_caller]
pub fn failed_if<T, E: std::error::Error>(
    outcome: &Result<T, E>,
    priority: Priority,
    message: &'static Message,
    what: impl Display,
) {
    if let Err(error) = outcome {
        say(priority, message, failure(what, error));
    }
}

/// What [`failed_if`] says: `what`, and the error with every cause under it
/// (§5d rule 39).
#[must_use]
pub fn failure(what: impl Display, error: &dyn std::error::Error) -> String {
    format!("{what}: {}", atomos_error::said(error))
}

/// Text written into `journal` at one priority, an entry of one message of
/// the catalogue for each line: a writer for what another crate writes as
/// text -- a refused command line, which `atomos_output::invoked_with_refusals`
/// writes as GNU's two lines -- so that it is said at the priority the
/// program says it at, and as an instance of the catalogue's entry, as
/// every entry is (CONTRIBUTING §5d rule 27). A line is said once it ends,
/// and what is left without an end when the writer is flushed or dropped.
#[derive(Debug)]
pub struct Lines<'j, J: Journal + ?Sized> {
    /// Where the lines go.
    journal: &'j mut J,
    /// Each line's priority.
    priority: Priority,
    /// The catalogue's entry each line is an instance of.
    message: &'static Message,
    /// What was written past the last line's end.
    pending: Vec<u8>,
}

impl<'j, J: Journal + ?Sized> Lines<'j, J> {
    /// Lines said in `journal` at `priority`, each an instance of the
    /// catalogue's `message`.
    #[must_use]
    pub fn new(journal: &'j mut J, priority: Priority, message: &'static Message) -> Self {
        Self {
            journal,
            priority,
            message,
            pending: Vec::new(),
        }
    }

    /// Says `line`, its bytes as text.
    fn said(&mut self, line: &[u8]) {
        let text = String::from_utf8_lossy(line);
        self.journal
            .record(&Entry::new(self.priority, self.message, &text));
    }
}

/// Where a program says its refused command line: [`Lines`] of the
/// catalogue's `command-line-refused` in `journal`, each at `priority`, the
/// level its program said a refusal at before its tree -- the one place
/// every program raises that message (C-WARNINGS-2), handed to
/// `atomos_output::invoked_with_refusals`.
#[must_use]
pub fn command_line_refusals<J: Journal + ?Sized>(
    journal: &mut J,
    priority: Priority,
) -> Lines<'_, J> {
    Lines::new(
        journal,
        priority,
        &crate::message::journal::COMMAND_LINE_REFUSED,
    )
}

impl<J: Journal + ?Sized> Write for Lines<'_, J> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(bytes);
        while let Some(end) = self.pending.iter().position(|&byte| byte == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=end).collect();
            self.said(&line[..end]);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            let left = std::mem::take(&mut self.pending);
            self.said(&left);
        }
        Ok(())
    }
}

impl<J: Journal + ?Sized> Drop for Lines<'_, J> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

/// Says `message` at debug in the process's journal, from the line that
/// calls it, with the fields `fields` makes -- made only where the
/// process's detail is debug: a debug line whose level is off makes
/// nothing and says nothing (decision 0352).
#[track_caller]
pub fn debug(message: &'static str, fields: impl FnOnce() -> Vec<Field>) {
    debug_at(detail::process(), &mut Process, message, fields);
}

/// Says `message` at debug in `journal`, which a program hands through its
/// code, as [`debug`] does in the process's: where the journal's detail
/// ([`Journal::detail`]) is debug.
#[track_caller]
pub fn debug_to(
    journal: &mut (impl Journal + ?Sized),
    message: &'static str,
    fields: impl FnOnce() -> Vec<Field>,
) {
    debug_at(journal.detail(), journal, message, fields);
}

/// Says `message` at debug in `journal` where `detail` is debug, with the
/// fields `fields` makes then. A debug line is the crate's own: its
/// message is a constant and an instance of no catalogue's message, so
/// that it is made here, never by a program's `Entry::unidentified`
/// (decision 0352).
#[track_caller]
fn debug_at(
    detail: Detail,
    journal: &mut (impl Journal + ?Sized),
    message: &'static str,
    fields: impl FnOnce() -> Vec<Field>,
) {
    if !detail.admits(crate::DEBUG) {
        return;
    }
    let fields = fields();
    journal.record(&Entry {
        priority: crate::DEBUG,
        message,
        identity: None,
        fields: &fields,
        place: Place::Source(Location::caller()),
        audit: false,
    });
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write as _};
    use std::os::fd::AsFd as _;
    use std::os::linux::fs::MetadataExt as _;
    use std::os::unix::net::UnixDatagram;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Instant;

    use super::{Journal, Lines, System, Way, debug_at, native, stream_is_the_journal};
    use crate::Priority;
    use crate::detail::{self, Detail};
    use crate::entry::{Entry, FieldName, LibraryPlace};
    use crate::field::{Field, Technical};
    use crate::life::Life;
    use crate::limit::{BURST, INTERVAL};
    use crate::message::journal::{COMMAND_LINE_REFUSED, ENTRIES_LEFT_OUT, ENTRIES_NOT_WAITED_FOR};

    /// A socket in `directory` that takes datagrams, as journald's does.
    fn journald(directory: &tempfile::TempDir) -> (UnixDatagram, std::path::PathBuf) {
        let path = directory.path().join("socket");
        let socket = UnixDatagram::bind(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        socket
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (socket, path)
    }

    /// Every datagram `socket` holds, as text.
    fn received(socket: &UnixDatagram) -> Vec<String> {
        let mut datagrams = Vec::new();
        let mut buffer = vec![0; 1 << 17];
        while let Ok(length) = socket.recv(&mut buffer) {
            datagrams.push(String::from_utf8_lossy(&buffer[..length]).into_owned());
        }
        datagrams
    }

    /// This process's standard error, as `JOURNAL_STREAM` names a stream.
    #[expect(
        clippy::disallowed_methods,
        reason = "standard error's descriptor read for the stream JOURNAL_STREAM names; nothing is written"
    )]
    fn standard_error() -> String {
        let metadata = io::stderr()
            .as_fd()
            .try_clone_to_owned()
            .and_then(|descriptor| std::fs::File::from(descriptor).metadata())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        format!("{}:{}", metadata.st_dev(), metadata.st_ino())
    }

    /// A directory of the test's own, shallow enough for a socket's path
    /// (§5d rule 31): the coverage build's temporary directory is too deep.
    fn temporary() -> tempfile::TempDir {
        atomos_testkit::shallow::directory("journal")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A failure is said with every cause under it, after what failed; a
    /// success says nothing (oracle: §5d rule 39's form, written out).
    #[test]
    fn a_failure_is_said_with_its_cause_and_a_success_not_at_all() {
        #[derive(Debug, thiserror::Error)]
        #[error("the history could not be opened")]
        struct Unopened(#[source] io::Error);
        let error = Unopened(io::Error::new(io::ErrorKind::NotFound, "no such file"));
        assert_eq!(
            super::failure("the app could not start", &error),
            "the app could not start: the history could not be opened: no such file"
        );
        // The two say through the process's journal, on the test's standard
        // error, which the runner keeps.
        let ok: Result<(), Unopened> = Ok(());
        super::failed_if(&ok, Priority::Warning, &ENTRIES_LEFT_OUT, "nothing failed");
        super::failed_if(
            &Err::<(), _>(error),
            Priority::Warning,
            &ENTRIES_LEFT_OUT,
            "the change could not be said",
        );
    }

    #[test]
    fn an_entry_reaches_journald_s_socket_as_its_native_fields() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let mut journal = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(journal.native.is_some());
        journal.record(&Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, "ready"));
        let datagrams = received(&socket);
        assert_eq!(datagrams.len(), 1);
        assert!(datagrams[0].starts_with("SYSLOG_IDENTIFIER=atomos-test\nPRIORITY=5\n"));
        assert!(datagrams[0].contains(&format!("MESSAGE_ID={}\n", ENTRIES_LEFT_OUT.id())));
        assert!(datagrams[0].ends_with("MESSAGE=ready\n"));
    }

    #[test]
    fn a_line_beyond_its_share_is_counted_and_the_count_said_once_its_interval_is_over() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let mut journal = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let start = Instant::now();
        let (mut looping, mut said) = (None, 0);
        for _ in 0..BURST + 3 {
            let entry = Entry::new(Priority::Error, &ENTRIES_LEFT_OUT, "permission denied");
            looping = Some(entry.place);
            journal.record_at(&entry, start + INTERVAL / 30);
            // Read as journald reads, as they come: a socket's queue holds a
            // few datagrams (`net.unix.max_dgram_qlen`), and a send to a full
            // one waits, as a write to journald's stream does.
            said += received(&socket).len();
        }
        let place = looping.unwrap_or_else(|| panic!("the loop ran"));
        let (file, line) = (
            place.file().unwrap_or_default(),
            place.line().unwrap_or_default(),
        );
        assert_eq!(file, file!());
        assert_eq!(said, usize::try_from(BURST).unwrap_or(0));
        journal.record_at(
            &Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "later"),
            start + INTERVAL * 2,
        );
        let datagrams = received(&socket);
        assert_eq!(datagrams.len(), 2);
        assert!(datagrams[0].contains(&format!("MESSAGE_ID={}\n", ENTRIES_LEFT_OUT.id())));
        assert!(datagrams[0].contains("PRIORITY=4\n"));
        assert!(datagrams[0].contains("ATOMOS_LEFT_OUT=3\n"));
        assert!(datagrams[0].contains(&format!("CODE_LINE={line}\n")));
        assert!(datagrams[0].contains(&format!(
            "MESSAGE=3 entries of {file}:{line} were left out in 30 s, beyond the {BURST} a line says\n"
        )));
        assert!(datagrams[1].ends_with("MESSAGE=later\n"));
    }

    /// A library's line beyond its share (boundary: one past it) is counted
    /// at the library's own place, which the count's entry names, its
    /// function too (oracle: decision 0256 §3, the datagrams journald takes).
    #[test]
    fn a_library_s_line_beyond_its_share_is_counted_at_the_library_s_place() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let mut journal = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let start = Instant::now();
        let place = LibraryPlace {
            file: Some("../gtk/gtkwidget.c"),
            line: Some(4021),
            function: Some("gtk_widget_measure"),
        };
        let mut said = 0;
        for _ in 0..=BURST {
            journal.record_at(
                &Entry::library(Priority::Warning, "Trying to measure", place),
                start,
            );
            said += received(&socket).len();
        }
        assert_eq!(said, usize::try_from(BURST).unwrap_or(0));
        journal.record_at(
            &Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "later"),
            start + INTERVAL,
        );
        let datagrams = received(&socket);
        assert_eq!(datagrams.len(), 2);
        assert!(datagrams[0].contains(&format!("MESSAGE_ID={}\n", ENTRIES_LEFT_OUT.id())));
        assert!(datagrams[0].contains(
            "CODE_FILE=../gtk/gtkwidget.c\nCODE_LINE=4021\nCODE_FUNC=gtk_widget_measure\n"
        ));
        assert!(datagrams[0].contains(&format!(
            "MESSAGE=1 entries of ../gtk/gtkwidget.c:4021 were left out in 30 s, beyond the {BURST} a line says\n"
        )));
    }

    /// An audit record passes every limit (boundary: three past a line's
    /// share), and counts toward none: the line's next ordinary entry is
    /// still said (oracle: decision 0256 §3, the datagrams journald takes).
    #[test]
    fn an_audit_record_is_said_whole_however_many_there_are() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let mut journal = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let start = Instant::now();
        let mut said = 0;
        for _ in 0..BURST + 3 {
            journal.record_at(
                &Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "a secret handed out").audited(),
                start,
            );
            said += received(&socket).len();
        }
        assert_eq!(said, usize::try_from(BURST + 3).unwrap_or(0));
        journal.record_at(
            &Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "and an ordinary one"),
            start,
        );
        let datagrams = received(&socket);
        assert_eq!(datagrams.len(), 1);
        assert!(datagrams[0].ends_with("MESSAGE=and an ordinary one\n"));
    }

    #[test]
    fn only_the_stream_that_is_standard_error_makes_the_journal_native() {
        let directory = temporary();
        let (_socket, path) = journald(&directory);
        let named = standard_error();
        assert!(stream_is_the_journal(Some(&named)));
        assert!(native(Some(&named), &path).is_some());
        assert!(native(Some(&named), &directory.path().join("none")).is_none());
        assert!(native(Some("1:1"), &path).is_none());
        for named in [None, Some(""), Some("12"), Some("a:1"), Some("1:b")] {
            assert!(!stream_is_the_journal(named), "{named:?}");
        }
    }

    /// A stream of the test's own: each entry's text, kept.
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);

    impl Journal for Kept {
        fn record(&mut self, entry: &Entry<'_>) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .record(entry);
        }
    }

    impl Kept {
        /// What was said to it.
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
                .into_owned()
        }
    }

    #[test]
    fn a_journal_that_refuses_an_entry_leaves_it_to_its_stream() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let stream = Kept::default();
        let mut journal = System::over(
            Some(
                super::connected(&path)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            ),
            "atomos-test".to_owned(),
            Box::new(stream.clone()),
        );
        let mut standard = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(socket);
        // Nobody reads the socket any more: the entry goes to the stream as
        // text, and nothing fails -- the stream a test gave, or standard
        // error, every journal's own.
        journal.record(&Entry::new(
            Priority::Info,
            &ENTRIES_LEFT_OUT,
            "said anyway",
        ));
        assert_eq!(stream.text(), "<6>[entries-left-out] said anyway\n");
        standard.record(&Entry::new(
            Priority::Info,
            &ENTRIES_LEFT_OUT,
            "and on standard error",
        ));
        assert!(System::to(&path, "atomos-test").is_err());
        assert!(format!("{journal:?}").starts_with("System { native: Some("));
    }

    /// A journal that follows a life says its entries by the socket until
    /// the life stops -- before it serves too, with the fields the native
    /// protocol alone carries -- and an entry without fields of its own by
    /// the stream once it stops, a catalogue's by its message's name; one
    /// with fields of its own always by the socket. Technique: the state transitions of the life (starting,
    /// serving, stopping) by the partition of the entry (plain, an
    /// identity, fields alone). Oracle: what arrives on the socket and on
    /// the stream (decision 0256 §1, journald's attribution of a datagram
    /// by its sender's `/proc`).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a plain entry of no message, the kind of line the stream takes once a life stops"
    )]
    fn a_plain_line_goes_by_the_stream_once_the_life_stops() {
        static LIFE: Life = Life::starting();
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let stream = Kept::default();
        let mut journal = System {
            life: Some(&LIFE),
            ..System::over(
                Some(
                    super::connected(&path)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                ),
                "atomos-test".to_owned(),
                Box::new(stream.clone()),
            )
        };
        let own = [Field::new(
            FieldName::new("ATOMOS_OWN"),
            &Technical("value"),
        )];
        // Each stage's three entries, and the messages the socket took of
        // them, read before the next stage: a socket's queue holds a few.
        let by_the_socket = |journal: &mut System, stage: &str| -> Vec<String> {
            journal.write(&Entry::unidentified(
                Priority::Info,
                &format!("plain {stage}"),
            ));
            journal.write(&Entry::new(
                Priority::Notice,
                &ENTRIES_LEFT_OUT,
                &format!("catalogued {stage}"),
            ));
            journal.write(
                &Entry::unidentified(Priority::Info, &format!("fielded {stage}")).with(&own),
            );
            received(&socket)
                .iter()
                .filter_map(|datagram| datagram.rsplit_once("MESSAGE="))
                .map(|(_, message)| message.trim_end().to_owned())
                .collect()
        };
        assert_eq!(
            by_the_socket(&mut journal, "starting"),
            ["plain starting", "catalogued starting", "fielded starting"]
        );
        LIFE.told("READY=1");
        assert_eq!(
            by_the_socket(&mut journal, "serving"),
            ["plain serving", "catalogued serving", "fielded serving"]
        );
        LIFE.told("STOPPING=1");
        assert_eq!(
            by_the_socket(&mut journal, "stopping"),
            ["fielded stopping"]
        );
        assert_eq!(
            stream.text(),
            "<6>plain stopping\n<5>[entries-left-out] catalogued stopping\n"
        );
    }

    /// The process's journal follows the process's life, which its
    /// notifications tell; a journal sent to a named socket follows none,
    /// and takes every entry there, whatever the process told, and one
    /// that keeps the stream follows none either. Oracle: the journals'
    /// lives, and the datagrams of a journal sent to a named socket.
    #[test]
    fn the_process_s_journal_follows_the_process_s_life_and_a_named_socket_s_none() {
        let process = System::of_the_process();
        assert!(
            process
                .life
                .is_some_and(|life| std::ptr::eq(life, &raw const crate::life::PROCESS)),
            "{process:?}"
        );
        // A confined process's journal opens no socket and follows nothing:
        // its filter would end it at the first datagram (decision 0139).
        let kept = System::over(None, "atomos-test".to_owned(), Box::new(super::Stream));
        assert!(kept.native.is_none() && kept.life.is_none(), "{kept:?}");
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let mut named = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(named.life.is_none());
        named.record(&Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "said there"));
        let datagrams = received(&socket);
        assert_eq!(datagrams.len(), 1, "{datagrams:?}");
        assert!(datagrams[0].ends_with("MESSAGE=said there\n"));
    }

    #[test]
    fn the_process_s_journal_is_named_for_its_program() {
        let journal = System::of_the_process();
        let program = std::env::current_exe()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let name = program
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        assert_eq!(journal.identifier, name);
    }

    /// Requirement: every entry is said from the line that calls `say`
    /// (CONTRIBUTING §5d rule 27, decision 0256 §1) -- the process's `say`,
    /// its unidentified form and a journal handed through the code alike.
    /// Oracle: the line `line!()` names, counted by the process's limit and
    /// carried by the recorded entry.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "an entry of no message, as a program not yet converted says one (ci/journal-unidentified.tsv)"
    )]
    fn every_say_is_counted_and_placed_at_the_caller_s_line() {
        // Each call begins on the line after the one that names it.
        let said = line!() + 1;
        super::say(Priority::Info, &ENTRIES_LEFT_OUT, "said");
        let unidentified = line!() + 1;
        super::record(&Entry::unidentified(Priority::Info, "unidentified"));
        {
            let journal = super::process()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(journal.limiter.said_at(file!(), said), 1);
            assert_eq!(journal.limiter.said_at(file!(), unidentified), 1);
        }
        let mut recording = crate::Recording::default();
        let journal: &mut dyn Journal = &mut recording;
        let handed = line!() + 1;
        journal.say(
            Priority::Warning,
            &ENTRIES_LEFT_OUT,
            format_args!("{} left", 3),
        );
        let [entry] = recording.entries.as_slice() else {
            panic!("one entry: {:?}", recording.entries);
        };
        assert_eq!(entry.priority, Priority::Warning);
        assert_eq!(entry.message, Some(&ENTRIES_LEFT_OUT));
        assert_eq!(entry.text, "3 left");
        assert_eq!(entry.line, Some(handed));
    }

    /// A journal threads share, `dyn Journal + Send` under their lock,
    /// says by the same `say`, placed at its caller's line.
    #[test]
    fn a_journal_threads_share_says_by_the_one_say() {
        let mut recording = crate::Recording::default();
        let shared = std::sync::Mutex::new(&mut recording as &mut (dyn Journal + Send));
        let mut locked = shared.lock().expect("unpoisoned");
        let handed = line!() + 1;
        locked.say(Priority::Notice, &ENTRIES_LEFT_OUT, "shared");
        drop(locked);
        let [entry] = recording.entries.as_slice() else {
            panic!("one entry: {:?}", recording.entries);
        };
        assert_eq!(entry.priority, Priority::Notice);
        assert_eq!(entry.message, Some(&ENTRIES_LEFT_OUT));
        assert_eq!(entry.text, "shared");
        assert_eq!(entry.line, Some(handed));
    }

    #[test]
    fn a_stream_takes_an_entry_as_its_text() {
        let mut stream = Vec::new();
        stream.record(&Entry::new(Priority::Warning, &ENTRIES_LEFT_OUT, "a\nb"));
        assert_eq!(stream, b"<4>[entries-left-out] a\n<4>b\n");
    }

    /// Verifies: REQ-ARG-15. Technique: partition -- two whole lines, a
    /// line written in parts, a rest without an end. Oracle: specification
    /// (an entry per line at the writer's priority; the rest said once
    /// flushed).
    #[test]
    fn lines_are_said_one_entry_each_at_the_writer_s_priority() {
        let mut journal: Vec<u8> = Vec::new();
        {
            let mut lines = Lines::new(&mut journal, Priority::Error, &COMMAND_LINE_REFUSED);
            lines
                .write_all(b"prog: unknown command 'x'\nTry 'prog --help'")
                .expect("written");
            lines
                .write_all(b" for more information.\n")
                .expect("written");
            lines.write_all(b"left").expect("written");
        }
        assert_eq!(
            String::from_utf8_lossy(&journal),
            "<3>[command-line-refused] prog: unknown command 'x'\n<3>[command-line-refused] Try \
             'prog --help' for more information.\n<3>[command-line-refused] left\n"
        );
    }

    /// A socket in `directory` that takes datagrams and is read by nobody
    /// until the test says, its queue filled first by senders of the
    /// test's own: journald far behind. Senders are added until a new one
    /// cannot send even one datagram, so that what is full is the queue
    /// (`net.unix.max_dgram_qlen`, systemd's 512), not a sender's own
    /// buffer, which a small datagram's sender fills first.
    fn far_behind(directory: &tempfile::TempDir, name: &str) -> (UnixDatagram, std::path::PathBuf) {
        let path = directory.path().join(name);
        let socket = UnixDatagram::bind(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        socket
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut fillers = Vec::new();
        loop {
            let filler = super::unwaiting(&path)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            if filler.send(b"MESSAGE=filler\n").is_err() {
                break;
            }
            while filler.send(b"MESSAGE=filler\n").is_ok() {}
            fillers.push(filler);
            assert!(fillers.len() < 10_000, "the queue never filled");
        }
        (socket, path)
    }

    /// Where the kernel says the thread `task` of this process sleeps: the
    /// function its wait is in, `unix_wait_for_peer` for a sender held by a
    /// full queue.
    fn sleeping_in(task: &str) -> String {
        std::fs::read_to_string(format!("/proc/self/task/{task}/wchan")).unwrap_or_default()
    }

    /// Every datagram `socket` holds that is no filler, as text.
    fn received_beside_filler(socket: &UnixDatagram) -> Vec<String> {
        received(socket)
            .into_iter()
            .filter(|datagram| datagram != "MESSAGE=filler\n")
            .collect()
    }

    /// At debug detail, a debug entry goes to the record and every other
    /// to the main journal (property over the priorities; oracle: what
    /// each socket received); at normal detail a debug entry goes nowhere.
    #[test]
    fn a_debug_entry_goes_to_the_record_and_every_other_to_the_main_journal() {
        let directory = temporary();
        let (main, main_path) = journald(&directory);
        let (record, record_path) = {
            let path = directory.path().join("record");
            let socket = UnixDatagram::bind(&path)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            socket
                .set_nonblocking(true)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (socket, path)
        };
        let mut journal = System::recording(&main_path, &record_path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for priority in Priority::ALL {
            journal.record(&Entry::new(priority, &ENTRIES_LEFT_OUT, "said"));
            let (to_main, to_record) = (received(&main), received(&record));
            let level = format!("PRIORITY={}\n", priority.level());
            if priority == crate::DEBUG {
                assert!(to_main.is_empty(), "{to_main:?}");
                assert_eq!(to_record.len(), 1);
                assert!(to_record[0].contains(&level));
            } else {
                assert!(to_record.is_empty(), "{priority:?}: {to_record:?}");
                assert_eq!(to_main.len(), 1, "{priority:?}");
                assert!(to_main[0].contains(&level));
            }
        }
        let mut normal = System::to(&main_path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        normal.record(&Entry::new(crate::DEBUG, &ENTRIES_LEFT_OUT, "not said"));
        assert_eq!(received(&main), Vec::<String>::new());
        assert_eq!(received(&record), Vec::<String>::new());
    }

    /// Verifies: decision 0352 (the review's finding 6). Technique:
    /// equivalence-partitioning. Oracle: specification.
    ///
    /// A journal at debug says once, into the record, that the program
    /// says its debug entries, by the catalogue's message, with the day
    /// they end where one is named; one at normal says nothing of it; and a
    /// journal of the process follows the process's detail, one a test made
    /// its own.
    #[test]
    fn a_raised_journal_says_once_that_it_says_its_debug_entries() {
        let directory = temporary();
        let (main, main_path) = journald(&directory);
        let (record, record_path) = {
            let path = directory.path().join("record");
            let socket = UnixDatagram::bind(&path)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            socket
                .set_nonblocking(true)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (socket, path)
        };
        for (expires, field) in [(Some("2027-01-31"), true), (None, false)] {
            let journal = System::recording(&main_path, &record_path, "atomos-test")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .announced(expires);
            let said = received(&record);
            assert_eq!(said.len(), 1, "{said:?}");
            assert!(
                said[0].contains(&format!(
                    "MESSAGE_ID={}\n",
                    crate::message::journal::DETAIL_RAISED.id()
                )),
                "{said:?}"
            );
            assert!(said[0].contains("PRIORITY=7\n"), "{said:?}");
            assert_eq!(
                said[0].contains("ATOMOS_DIAGNOSTICS_EXPIRES=2027-01-31\n"),
                field,
                "{said:?}"
            );
            assert_eq!(journal.detail(), Detail::Debug);
        }
        let normal = System::to(&main_path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .announced(Some("2027-01-31"));
        assert_eq!(received(&main), Vec::<String>::new());
        assert_eq!(received(&record), Vec::<String>::new());
        assert_eq!(normal.detail(), Detail::Normal);
        let of_the_process = System {
            detail: Detail::Debug,
            of_the_process: true,
            ..normal
        };
        assert_eq!(of_the_process.detail(), detail::process());
    }

    /// Verifies: the coordinator's ruling on coretech-r27's batch 3 (2).
    /// Technique: equivalence-partitioning. Oracle: what the socket
    /// received, and the kernel's refusal.
    ///
    /// A send that says whether the entry went: taken, received whole; no
    /// journald listening any more, an error; no socket at all, an error;
    /// and the process's journal answers as its socket does.
    #[test]
    fn a_send_says_whether_journald_took_the_entry() {
        let directory = temporary();
        let (main, main_path) = journald(&directory);
        let journal = System::to(&main_path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        journal
            .send(&Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, "sent"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = received(&main);
        assert_eq!(said.len(), 1);
        assert!(said[0].ends_with("MESSAGE=sent\n"), "{said:?}");
        drop(main);
        assert!(
            journal
                .send(&Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, "refused"))
                .is_err()
        );
        let unconnected = System::over(None, "atomos-test".to_owned(), Box::new(Vec::new()));
        assert_eq!(
            unconnected
                .send(&Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, "nowhere"))
                .map_err(|error| error.kind()),
            Err(io::ErrorKind::NotConnected)
        );
        let connected = super::process()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .native
            .is_some();
        let sent = super::send(&Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "the test's"));
        assert!(connected || sent.is_err(), "{sent:?}");
        // A debug entry goes to the record, where the journal has one.
        let (kept, apart) = (temporary(), temporary());
        let (record, record_path) = journald(&kept);
        let (other, other_path) = journald(&apart);
        let recording = System::recording(&other_path, &record_path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        recording
            .send(&Entry::new(crate::DEBUG, &ENTRIES_LEFT_OUT, "recorded"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(received(&other), Vec::<String>::new());
        let said = received(&record);
        assert!(
            said.len() == 1 && said[0].ends_with("MESSAGE=recorded\n"),
            "{said:?}"
        );
    }

    /// The count of what the record left out waits for the main journal as
    /// well: the record taking an entry again while the main journal is
    /// far behind keeps the count, said once both take it.
    #[test]
    fn a_count_the_main_journal_cannot_take_is_kept_until_it_can() {
        let directory = temporary();
        let (main, main_path) = far_behind(&directory, "main");
        let (record, record_path) = far_behind(&directory, "record");
        let mut journal = System::recording(&main_path, &record_path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        journal.record(&Entry::new(crate::DEBUG, &ENTRIES_LEFT_OUT, "left out"));
        assert_eq!(journal.behind(Way::Record), 1);
        let _ = received(&record);
        journal.record(&Entry::new(crate::DEBUG, &ENTRIES_LEFT_OUT, "taken"));
        assert_eq!(journal.behind(Way::Record), 1, "the count was kept");
        let _ = received(&main);
        journal.record(&Entry::new(crate::DEBUG, &ENTRIES_LEFT_OUT, "taken too"));
        assert_eq!(journal.behind(Way::Record), 0);
        let counted = received_beside_filler(&main);
        assert!(
            counted.len() == 1 && counted[0].contains("ATOMOS_LEFT_OUT=1\n"),
            "{counted:?}"
        );
    }

    /// Where the record takes nothing -- a machine whose image raises no
    /// detail, debugged for one run by `RestartMode=debug` -- a debug entry
    /// goes to the main journal, without waiting.
    #[test]
    fn without_the_record_a_debug_entry_goes_to_the_main_journal() {
        let directory = temporary();
        let (main, main_path) = journald(&directory);
        let mut journal =
            System::recording(&main_path, &directory.path().join("none"), "atomos-test")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        journal.record(&Entry::new(
            crate::DEBUG,
            &ENTRIES_LEFT_OUT,
            "to the main journal",
        ));
        let datagrams = received(&main);
        assert_eq!(datagrams.len(), 1);
        assert!(datagrams[0].ends_with("MESSAGE=to the main journal\n"));
    }

    /// A debug entry journald is too far behind to take is left out and
    /// counted -- no warning for each -- and the count said to the main
    /// journal once the record takes an entry again; an
    /// entry at info waits for journald and is said. Boundary: the record's
    /// queue full, then read empty. Oracle: what the sockets received.
    #[test]
    fn a_debug_entry_journald_cannot_take_is_counted_and_an_info_entry_waits() {
        let directory = temporary();
        let (main, main_path) = journald(&directory);
        let (record, record_path) = far_behind(&directory, "record");
        let mut journal = System::recording(&main_path, &record_path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Until the journal's own socket is held back too, whichever of the
        // queue and the sender's buffer is the bound.
        let mut sent = 0;
        while journal.behind(Way::Record) == 0 {
            journal.record(&Entry::new(
                crate::DEBUG,
                &ENTRIES_LEFT_OUT,
                "said or left out",
            ));
            sent += 1;
            assert!(sent < 100_000, "journald's queue never filled");
        }
        journal.record(&Entry::new(crate::DEBUG, &ENTRIES_LEFT_OUT, "left out"));
        journal.record(&Entry::new(crate::DEBUG, &ENTRIES_LEFT_OUT, "left out too"));
        assert_eq!(journal.behind(Way::Record), 3);
        assert_eq!(journal.behind(Way::Main), 0);
        assert!(
            received(&main).is_empty(),
            "nothing went to the main journal"
        );
        let _ = received(&record);
        journal.record(&Entry::new(crate::DEBUG, &ENTRIES_LEFT_OUT, "taken"));
        // The count is the main journal's, a warning; the record has the
        // entry alone.
        let counted = received(&main);
        assert_eq!(counted.len(), 1, "{counted:?}");
        assert!(counted[0].contains(&format!("MESSAGE_ID={}\n", ENTRIES_NOT_WAITED_FOR.id())));
        assert!(counted[0].contains("ATOMOS_LEFT_OUT=3\n"));
        assert!(counted[0].contains("PRIORITY=4\n"));
        let datagrams = received(&record);
        assert_eq!(datagrams.len(), 1, "{datagrams:?}");
        assert!(datagrams[0].ends_with("MESSAGE=taken\n"));
        assert_eq!(journal.behind(Way::Record), 0);
        // The main journal far behind: an info entry waits until journald
        // reads, and is said, never counted.
        let (slow, slow_path) = far_behind(&directory, "slow");
        drop(main);
        let mut waiting = System::recording(&slow_path, &record_path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (told, task) = std::sync::mpsc::channel();
        let sender = std::thread::spawn(move || {
            let me = std::fs::read_link("/proc/thread-self")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let _ = told.send(
                me.file_name()
                    .map_or_else(String::new, |task| task.to_string_lossy().into_owned()),
            );
            waiting.record(&Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "waited for"));
            waiting.behind(Way::Main)
        });
        let task = task
            .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("the sender's thread: {}", atomos_error::said(&error)));
        // Held by the full queue: asleep in the send, with nothing of it
        // read -- a sender that did not wait would have ended.
        let deadline = Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
        while sleeping_in(&task) != "unix_wait_for_peer" {
            assert!(
                !sender.is_finished() && Instant::now() < deadline,
                "the info entry was not held by the full queue: {}",
                sleeping_in(&task)
            );
            std::thread::yield_now();
        }
        assert!(!sender.is_finished());
        let mut said = Vec::new();
        while !said
            .iter()
            .any(|datagram: &String| datagram.ends_with("MESSAGE=waited for\n"))
        {
            assert!(
                atomos_testkit::peers::readable(&slow, atomos_testkit::timeout::Timeout::Answer),
                "the waiting entry did not come"
            );
            said.extend(received_beside_filler(&slow));
        }
        let left_out = sender.join().unwrap_or_else(|_| panic!("the sender ended"));
        assert_eq!(left_out, 0);
    }

    /// A thread's journal that never waits sends every priority without
    /// waiting: at info and at error, where journald is behind, the entry
    /// is counted, never said on the stream, and the count said after the
    /// first entry that goes through again (oracle: the socket and the
    /// stream).
    #[test]
    fn a_journal_that_never_waits_counts_an_entry_of_any_priority_journald_cannot_take() {
        let directory = temporary();
        let (main, main_path) = far_behind(&directory, "main");
        let stream = Kept::default();
        let mut journal = System::over(
            Some(
                super::connected(&main_path)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            ),
            "atomos-test".to_owned(),
            Box::new(stream.clone()),
        );
        journal.unwait();
        assert!(!journal.waits);
        let mut sent = 0;
        while journal.behind(Way::Main) == 0 {
            journal.record(&Entry::new(
                Priority::Info,
                &ENTRIES_LEFT_OUT,
                "said or not waited for",
            ));
            sent += 1;
            assert!(sent < 100_000, "journald's queue never filled");
        }
        journal.record(&Entry::new(Priority::Error, &ENTRIES_LEFT_OUT, "nor this"));
        assert_eq!(journal.behind(Way::Main), 2);
        assert_eq!(stream.text(), "");
        let _ = received(&main);
        journal.record(&Entry::new(Priority::Error, &ENTRIES_LEFT_OUT, "taken"));
        let datagrams = received(&main);
        assert_eq!(datagrams.len(), 2, "{datagrams:?}");
        assert!(datagrams[0].ends_with("MESSAGE=taken\n"));
        assert!(datagrams[1].contains("ATOMOS_LEFT_OUT=2\n"));
        assert!(datagrams[1].contains("PRIORITY=4\n"));
        assert_eq!(journal.behind(Way::Main), 0);
        // Without journald, a journal that never waits writes its stream.
        let stream = Kept::default();
        let mut alone = System::over(None, "atomos-test".to_owned(), Box::new(stream.clone()));
        alone.unwait();
        alone.record(&Entry::new(
            Priority::Info,
            &ENTRIES_LEFT_OUT,
            "on the stream",
        ));
        assert_eq!(stream.text(), "<6>[entries-left-out] on the stream\n");
    }

    /// The process's journal that never waits is the process's, its every
    /// send unwaiting.
    #[test]
    fn the_unwaiting_journal_of_a_thread_never_waits() {
        let journal = System::unwaiting();
        assert!(!journal.waits);
        assert_eq!(journal.identifier, System::of_the_process().identifier);
    }

    /// A journal of a detail of its own says a debug line where it is
    /// debug and none where it is normal, whatever the process's; every
    /// other priority at both (decision table: detail by priority).
    #[test]
    fn a_detailed_journal_says_debug_by_its_own_detail() {
        for detail in [Detail::Normal, Detail::Debug] {
            let mut journal = super::Detailed {
                journal: Vec::new(),
                detail,
            };
            assert_eq!(journal.detail(), detail);
            super::debug_to(&mut journal, "a decision", Vec::new);
            journal.record(&Entry::new(crate::DEBUG, &ENTRIES_LEFT_OUT, "by hand"));
            journal.record(&Entry::new(
                Priority::Info,
                &ENTRIES_LEFT_OUT,
                "what was done",
            ));
            let said = String::from_utf8_lossy(&journal.journal).into_owned();
            match detail {
                Detail::Debug => assert_eq!(
                    said,
                    "<7>a decision\n<7>[entries-left-out] by hand\n<6>[entries-left-out] what was done\n"
                ),
                Detail::Normal => assert_eq!(said, "<6>[entries-left-out] what was done\n"),
            }
        }
    }

    /// A debug line's fields are made only where the detail is debug: at
    /// normal detail nothing is made and nothing said (a counter of the
    /// fields' maker); at debug the entry is said with them.
    #[test]
    fn a_debug_line_makes_its_fields_only_where_its_level_is_on() {
        const COUNT: FieldName = FieldName::new("ATOMOS_COUNT");
        let mut made = 0;
        let mut text = Vec::new();
        debug_at(Detail::Normal, &mut text, "a decision", || {
            made += 1;
            vec![Field::new(COUNT, &1_u8)]
        });
        assert_eq!((made, text.as_slice()), (0, &b""[..]));
        let kept = Kept::default();
        let mut journal = kept.clone();
        debug_at(Detail::Debug, &mut journal, "a decision", || {
            made += 1;
            vec![Field::new(COUNT, &1_u8)]
        });
        assert_eq!(made, 1);
        assert_eq!(kept.text(), "<7>a decision\n");
        // The process's own, at the detail the tests run at.
        super::debug("a decision of the process", Vec::new);
        super::debug_to(&mut text, "a decision handed", Vec::new);
        let expected: &[u8] = if crate::detail::process() == Detail::Debug {
            b"<7>a decision handed\n"
        } else {
            b""
        };
        assert_eq!(text, expected);
    }
}
