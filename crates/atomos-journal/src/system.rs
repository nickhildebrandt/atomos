// SPDX-License-Identifier: Apache-2.0

//! Where a program's entries go: a [`Journal`]. The process's own is one
//! [`System`], reached by [`say`], [`record`] or [`Process`], which speaks
//! journald's native protocol where the program's standard error is
//! journald's stream -- a service's, an app's the session started -- and
//! writes text on standard error where it is not, as when a person runs the
//! program at a terminal; a test hands a program any [`std::io::Write`],
//! which takes the entries as text. A test whose program says through the
//! process's journal -- an app's window, in the test's own process -- gives
//! that journal another place first ([`say_to`]), and asks it what was said.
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
use std::path::Path;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Instant;

use crate::Priority;
use crate::entry::{Entry, FieldName};
use crate::limit::{LeftOut, Limiter, Line, Verdict};
use crate::message::Message;
use crate::message::journal::{ENTRIES_LEFT_OUT, SHARE_REACHED};

/// The socket journald takes native entries on.
pub const SOCKET: &str = "/run/systemd/journal/socket";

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

/// Where a program's entries go.
pub trait Journal {
    /// Says `entry`.
    fn record(&mut self, entry: &Entry<'_>);
}

impl dyn Journal + '_ {
    /// Says `text`, an instance of the catalogue's `message`, at `priority`,
    /// from the line that calls it: how a program that hands its journal
    /// through its code says an entry (CONTRIBUTING §5d rule 27), as
    /// [`say`] does for the process. A part handed a journal says through
    /// it so, where the line is said: called through a `&mut dyn Journal`,
    /// it hands the caller's place on, where a function value that took
    /// the priority and the text would say every line from its own
    /// (decision 0256 §3, amended 2026-12-28).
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
            .field("identifier", &self.identifier)
            .field("limiter", &self.limiter)
            .finish_non_exhaustive()
    }
}

impl System {
    /// The process's journal, as its environment and standard error say.
    fn of_the_process() -> Self {
        let named = std::env::var(STREAM).ok();
        Self::over(
            native(named.as_deref(), Path::new(SOCKET)),
            program(),
            Box::new(Stream),
        )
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

    fn over(
        native: Option<UnixDatagram>,
        identifier: String,
        stream: Box<dyn Journal + Send>,
    ) -> Self {
        Self {
            native,
            identifier,
            limiter: Limiter::default(),
            stream,
        }
    }

    /// Says `entry` to journald, or where it does not go there, to its
    /// stream.
    fn write(&mut self, entry: &Entry<'_>) {
        if let Some(socket) = &self.native
            && socket.send(&entry.native(&self.identifier)).is_ok()
        {
            return;
        }
        self.stream.record(entry);
    }
}

impl Journal for System {
    fn record(&mut self, entry: &Entry<'_>) {
        self.record_at(entry, Instant::now());
    }
}

impl System {
    /// Says `entry` as said at `now`: first what lines left out in an
    /// interval that is over, then the entry, if its line has not said its
    /// share -- or, the first time in the interval that it has, that the
    /// line reached it. An audit record is said whole, and counts toward no
    /// share.
    fn record_at(&mut self, entry: &Entry<'_>, now: Instant) {
        if entry.audit {
            self.write(entry);
            return;
        }
        let (verdict, ended) = self
            .limiter
            .admit(Line::of(&entry.place, entry.message), now);
        for left_out in ended {
            self.write_left_out(&left_out);
        }
        match verdict {
            Verdict::Said => self.write(entry),
            Verdict::Reached { remaining } => self.write_reached(entry, remaining),
            Verdict::LeftOut => {}
        }
    }

    /// Says, at `now`, the count of every line's entries left out in the
    /// interval that runs: what a program says as it ends in order.
    fn flush_at(&mut self, now: Instant) {
        for left_out in self.limiter.flush(now) {
            self.write_left_out(&left_out);
        }
    }

    /// Says, at the line that said `entry`, that the line reached its share
    /// and what it says for the `remaining` of the interval is left out.
    fn write_reached(&mut self, entry: &Entry<'_>, remaining: std::time::Duration) {
        let text = format!(
            "{} said the {} entries a line says in {} s; what it says in the {} s left of them \
             is left out and counted",
            Line::of(&entry.place, entry.message),
            crate::limit::BURST,
            crate::limit::INTERVAL.as_secs(),
            // Whole seconds, a part of one counted as one: never "0 s".
            remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0),
        );
        self.write(&Entry {
            priority: Priority::Warning,
            message: &text,
            identity: Some(&SHARE_REACHED),
            fields: &[],
            place: entry.place,
            audit: false,
        });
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
        let count = left_out.count.to_string();
        self.write(&Entry {
            priority: Priority::Warning,
            message: &text,
            identity: Some(&ENTRIES_LEFT_OUT),
            fields: &[(LEFT_OUT, &count)],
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
    PROCESS.get_or_init(|| Mutex::new(System::of_the_process()))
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
/// 0256 as amended 2026-12-26).
pub fn keep_the_stream() -> bool {
    PROCESS
        .set(Mutex::new(System::over(None, program(), Box::new(Stream))))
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

/// Says what the process's journal holds back: the count of every line's
/// entries left out in the interval that runs, as
/// [`ENTRIES_LEFT_OUT`], for as long as it ran (decision 0256 §3, amended
/// 2026-12-28). Called by the ending a program goes through when it ends in
/// order, so that no count is lost with the interval; nothing where nothing
/// was left out, or the process said nothing.
pub fn flush() {
    if let Some(journal) = PROCESS.get() {
        journal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .flush_at(Instant::now());
    }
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

#[cfg(test)]
mod tests {
    use std::io;
    use std::os::fd::AsFd as _;
    use std::os::linux::fs::MetadataExt as _;
    use std::os::unix::net::UnixDatagram;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Instant;

    use super::{Journal, System, native, stream_is_the_journal};
    use crate::Priority;
    use crate::entry::{Deferred, Entry, LibraryPlace};
    use crate::limit::{BURST, INTERVAL};
    use crate::message::journal::{ENTRIES_LEFT_OUT, SHARE_REACHED};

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
        // Its share, and once that it reached it.
        assert_eq!(said, usize::try_from(BURST + 1).unwrap_or(0));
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
        // Its share, and once that it reached it.
        assert_eq!(said, usize::try_from(BURST + 1).unwrap_or(0));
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

    /// The first entry past a line's share is said in its place as
    /// `share-reached`, at the line, with how long the interval still runs;
    /// the next is left out without a word (oracle: decision 0256 §3,
    /// amended 2026-12-28, the datagrams journald takes).
    #[test]
    fn the_first_entry_past_a_line_s_share_says_that_the_line_reached_it() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let mut journal = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let start = Instant::now();
        let mut said = Vec::new();
        let mut looping = None;
        for at in 0..BURST + 2 {
            let entry = Entry::new(Priority::Debug, &ENTRIES_LEFT_OUT, "a frame's record");
            looping = Some(entry.place);
            // The share said at the interval's start, the rest a third
            // into it.
            let now = if at < BURST {
                start
            } else {
                start + INTERVAL / 3
            };
            journal.record_at(&entry, now);
            said.extend(received(&socket));
        }
        let place = looping.unwrap_or_else(|| panic!("the loop ran"));
        assert_eq!(said.len(), usize::try_from(BURST + 1).unwrap_or(0));
        let reached = &said[said.len() - 1];
        assert!(reached.contains(&format!("MESSAGE_ID={}\n", SHARE_REACHED.id())));
        assert!(reached.contains("PRIORITY=4\n"));
        assert!(reached.contains(&format!("CODE_LINE={}\n", place.line().unwrap_or_default())));
        assert!(reached.ends_with(&format!(
            "MESSAGE={place} said the {BURST} entries a line says in 30 s; what it says in the 20 s \
             left of them is left out and counted\n",
        )));
    }

    /// The interval's last part of a second is said as one second left, not
    /// as none (boundary: the share spent 29.5 s into the interval).
    #[test]
    fn the_last_part_of_a_second_is_said_as_one_second_left() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let mut journal = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let start = Instant::now();
        let mut said = Vec::new();
        for at in 0..=BURST {
            let now = if at == 0 {
                start
            } else {
                start + INTERVAL / 60 * 59
            };
            journal.record_at(&Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "late"), now);
            said.extend(received(&socket));
        }
        let reached = &said[said.len() - 1];
        assert!(
            reached.contains("what it says in the 1 s left of them"),
            "{reached}"
        );
    }

    /// An ending inside the interval: the count of what was left out so
    /// far, at the line, for as long as the interval ran (boundary: an end
    /// a third into it), and nothing more at a second end.
    #[test]
    fn a_flush_inside_the_interval_says_the_count_for_as_long_as_it_ran() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let mut journal = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let start = Instant::now();
        let mut looping = None;
        for _ in 0..BURST + 4 {
            let entry = Entry::new(Priority::Debug, &ENTRIES_LEFT_OUT, "a frame's record");
            looping = Some(entry.place);
            journal.record_at(&entry, start);
            let _ = received(&socket);
        }
        let place = looping.unwrap_or_else(|| panic!("the loop ran"));
        journal.flush_at(start + INTERVAL / 3);
        let datagrams = received(&socket);
        assert_eq!(datagrams.len(), 1);
        assert!(datagrams[0].contains(&format!("MESSAGE_ID={}\n", ENTRIES_LEFT_OUT.id())));
        assert!(datagrams[0].contains("ATOMOS_LEFT_OUT=4\n"));
        assert!(datagrams[0].ends_with(&format!(
            "MESSAGE=4 entries of {place} were left out in 10 s, beyond the {BURST} a line says\n",
        )));
        journal.flush_at(start + INTERVAL / 2);
        assert_eq!(received(&socket).len(), 0);
    }

    /// Two places say through one helper, which hands its caller's place
    /// on (`#[track_caller]`) -- once as a generic function over the
    /// journal, once through a `&mut dyn Journal` -- and one of them is
    /// loud: the other's line is said, each its own share (oracle: decision
    /// 0256 §3, amended 2026-12-28; train U's lost "stopping" line).
    #[test]
    fn two_places_through_one_helper_each_say_their_own_share() {
        #[track_caller]
        fn handed(journal: &mut dyn Journal, text: &str) {
            journal.say(Priority::Info, &ENTRIES_LEFT_OUT, text);
        }
        #[track_caller]
        fn over<J: Journal>(journal: &mut J, text: &str) {
            let journal: &mut dyn Journal = journal;
            journal.say(Priority::Info, &ENTRIES_LEFT_OUT, text);
        }
        // Through the `dyn` helper.
        let stream = Kept::default();
        let mut journal = System::over(None, "atomos-test".to_owned(), Box::new(stream.clone()));
        for _ in 0..BURST + 10 {
            handed(&mut journal, "loud");
        }
        handed(&mut journal, "quiet");
        // Through the generic helper.
        let generic = Kept::default();
        let mut second = System::over(None, "atomos-test".to_owned(), Box::new(generic.clone()));
        for _ in 0..BURST + 10 {
            over(&mut second, "loud");
        }
        over(&mut second, "quiet");
        for text in [stream.text(), generic.text()] {
            assert!(
                text.ends_with("<6>[entries-left-out] quiet\n"),
                "{}",
                &text[text.len() - 300..]
            );
            assert_eq!(
                text.matches("<6>[entries-left-out] loud\n").count(),
                usize::try_from(BURST).unwrap_or(0)
            );
            assert_eq!(text.matches("[share-reached]").count(), 1);
        }
    }

    /// A line made earlier and said later is counted at the place that
    /// made it, not at the place that says it: two places' deferred lines
    /// said by one loop, one of them loud, each spend a share of their own
    /// (oracle: decision 0256 §3, amended 2026-12-28; train U's lost
    /// "stopping" line, said with the session's lines by one loop).
    #[test]
    fn deferred_lines_said_by_one_loop_each_spend_their_own_share() {
        let stream = Kept::default();
        let mut journal = System::over(None, "atomos-test".to_owned(), Box::new(stream.clone()));
        let mut made = Vec::new();
        for _ in 0..BURST + 10 {
            made.push(Deferred::new(Priority::Debug, &ENTRIES_LEFT_OUT, "loud"));
        }
        made.push(Deferred::new(Priority::Notice, &ENTRIES_LEFT_OUT, "quiet"));
        for line in &made {
            journal.record(&line.entry());
        }
        let text = stream.text();
        assert!(
            text.ends_with("<5>[entries-left-out] quiet\n"),
            "{}",
            &text[text.len() - 300..]
        );
        assert_eq!(
            text.matches("<7>[entries-left-out] loud\n").count(),
            usize::try_from(BURST).unwrap_or(0)
        );
        assert_eq!(text.matches("[share-reached]").count(), 1);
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
}
