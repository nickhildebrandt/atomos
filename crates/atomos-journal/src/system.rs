// SPDX-License-Identifier: Apache-2.0

//! Where a program's entries go: a [`Journal`]. The process's own is one
//! [`System`], reached by [`say`], [`record`] or [`Process`], which speaks
//! journald's native protocol where the program's standard error is
//! journald's stream -- a service's, an app's the session started -- and
//! writes text on standard error where it is not, as when a person runs the
//! program at a terminal; a test hands a program any [`std::io::Write`],
//! which takes the entries as text. A program that keeps the stream
//! ([`keep_the_stream`]) writes its plain lines there as text, and still
//! sends an entry of the catalogue, or one with fields of its own, by the
//! native protocol, which alone carries them.
//! A test whose program says through the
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

use std::io::{self, Write};
use std::os::fd::AsFd as _;
use std::os::linux::fs::MetadataExt as _;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Instant;

use crate::Priority;
use crate::entry::{Entry, FieldName};
use crate::limit::{LeftOut, Limiter, Verdict};
use crate::message::{ENTRIES_LEFT_OUT, SHARE_REACHED};

/// The socket journald takes native entries on.
pub const SOCKET: &str = "/run/systemd/journal/socket";

/// The field an [`ENTRIES_LEFT_OUT`] entry counts in.
const LEFT_OUT: FieldName = FieldName::new("ATOMOS_LEFT_OUT");

/// Where a program's entries go.
pub trait Journal {
    /// Says `entry`.
    fn record(&mut self, entry: &Entry<'_>);

    /// Says `text` at `priority`, from the line that calls it -- through a
    /// `&mut dyn Journal` too, whose call hands the caller's place on. The
    /// way a part handed a journal says a line; a function value that took
    /// the priority and the text would say every line from its own.
    #[track_caller]
    fn say(&mut self, priority: Priority, text: &str) {
        self.record(&Entry::new(priority, text));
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
    /// Whether the program keeps the stream ([`keep_the_stream`]): its
    /// plain lines go there as text, and only an entry the stream cannot
    /// carry whole goes to the socket.
    stream_kept: bool,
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
            .field("stream_kept", &self.stream_kept)
            .field("identifier", &self.identifier)
            .field("limiter", &self.limiter)
            .finish_non_exhaustive()
    }
}

impl System {
    /// The process's journal, as its environment and standard error say.
    fn of_the_process() -> Self {
        let named = std::env::var("JOURNAL_STREAM").ok();
        Self::over(
            native(named.as_deref(), Path::new(SOCKET)),
            program(),
            Box::new(Stream),
        )
    }

    /// The journal of a process that keeps the stream ([`keep_the_stream`]):
    /// a plain line as text on standard error, an entry with an identity or
    /// fields to journald's socket where the stream is journald's, as the
    /// environment says.
    fn keeping_the_stream() -> Self {
        let named = std::env::var("JOURNAL_STREAM").ok();
        Self {
            stream_kept: true,
            ..Self::over(
                native(named.as_deref(), Path::new(SOCKET)),
                program(),
                Box::new(Stream),
            )
        }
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
            stream_kept: false,
            identifier,
            limiter: Limiter::default(),
            stream,
        }
    }

    /// Says `entry` to journald, or where it does not go there, to its
    /// stream. Where the stream is kept, a plain line goes to the stream
    /// first: text carries all of it, and the console's copy of the stream
    /// shows it.
    fn write(&mut self, entry: &Entry<'_>) {
        let plain = entry.identity.is_none() && entry.fields.is_empty();
        if let Some(socket) = &self.native
            && !(self.stream_kept && plain)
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
        let (verdict, ended) = self.limiter.admit(entry.location, now);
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
            "{}:{} said the {} entries a line says in {} s; what it says in the {} s left of \
             them is left out and counted",
            entry.location.file(),
            entry.location.line(),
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
            location: entry.location,
            audit: false,
        });
    }

    /// Says what `left_out` counts, at the line that said too much.
    fn write_left_out(&mut self, left_out: &LeftOut) {
        let text = format!(
            "{} entries of {}:{} were left out in {} s, beyond the {} a line says",
            left_out.count,
            left_out.location.file(),
            left_out.location.line(),
            left_out.within.as_secs(),
            crate::limit::BURST,
        );
        let count = left_out.count.to_string();
        self.write(&Entry {
            priority: Priority::Warning,
            message: &text,
            identity: Some(&ENTRIES_LEFT_OUT),
            fields: &[(LEFT_OUT, &count)],
            location: left_out.location,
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
/// takes with each line's priority. Called first in `main`; false where the
/// process's journal was made before. For two kinds of program:
///
/// - one whose unit hands its standard error to the console as well
///   (`StandardError=journal+console`) -- the keyring, whose vault that does
///   not open says why there: journald sends to the console what reaches it
///   by the stream, and nothing that reaches it by its socket. A test image
///   has journald forward everything to the console
///   (`systemd.journald.forward_to_console`), which needs nothing of this;
/// - one that ends when its work is done, often right after its first line
///   -- a oneshot, a helper, an instance for one connection: journald learns
///   a datagram's unit from its sender's `/proc`, which a process that has
///   ended no longer has, and a stream's as the stream is opened, so that
///   `journalctl -u` finds every line of it.
///
/// An entry of the catalogue, or one with fields of its own, still goes to
/// journald's socket where the stream is journald's: text keeps neither its
/// `MESSAGE_ID` nor its fields, by which a reader and `journalctl -x` find
/// it. Where the socket is not there, it is said as text too.
pub fn keep_the_stream() -> bool {
    PROCESS
        .set(Mutex::new(System::keeping_the_stream()))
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

/// A journal that begins every entry's message with a program's `name` --
/// `atomos-keyring: ` -- as journald's console and a person reading a stream
/// see it, and says it to `journal` from the place the entry carries
/// (decision 0256 §3, amended 2026-12-28): the one way a program names its
/// lines, its parts handed it as they are handed any journal.
#[derive(Debug, Clone, Copy)]
pub struct Named<J> {
    /// What begins every message, the program's name and `: `.
    pub name: &'static str,
    /// Where the named entries go: [`Process`], or a test's.
    pub journal: J,
}

impl<J: Journal> Journal for Named<J> {
    fn record(&mut self, entry: &Entry<'_>) {
        named(&mut self.journal, self.name, entry);
    }
}

/// Says `entry` to `journal` with `name` before its message, everything
/// else of it kept -- its place too: what [`Named`] says, for a part that
/// is handed a `&mut dyn Journal` and says a line made earlier
/// ([`Deferred::entry`](crate::entry::Deferred::entry)) as its program's.
pub fn named(journal: &mut dyn Journal, name: &str, entry: &Entry<'_>) {
    let message = format!("{name}{}", entry.message);
    journal.record(&Entry {
        message: &message,
        ..*entry
    });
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

/// Says `text` at `priority` in the process's journal, from the line that
/// calls it.
#[track_caller]
pub fn say(priority: Priority, text: &str) {
    record(&Entry::new(priority, text));
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::os::fd::AsFd as _;
    use std::os::linux::fs::MetadataExt as _;
    use std::os::unix::net::UnixDatagram;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Instant;

    use super::{Journal, Named, System, native, stream_is_the_journal};
    use crate::entry::{Deferred, Entry, FieldName};
    use crate::limit::{BURST, INTERVAL};
    use crate::message::{ENTRIES_LEFT_OUT, SHARE_REACHED};
    use crate::{Priority, Recording};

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

    #[test]
    fn an_entry_reaches_journald_s_socket_as_its_native_fields() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let mut journal = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(journal.native.is_some());
        journal.record(&Entry::new(Priority::Notice, "ready").of(&ENTRIES_LEFT_OUT));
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
            let entry = Entry::new(Priority::Error, "permission denied");
            looping = Some(entry.location);
            journal.record_at(&entry, start + INTERVAL / 30);
            // Read as journald reads, as they come: a socket's queue holds a
            // few datagrams (`net.unix.max_dgram_qlen`), and a send to a full
            // one waits, as a write to journald's stream does.
            said += received(&socket).len();
        }
        let location = looping.unwrap_or_else(|| panic!("the loop ran"));
        // Its share, and once that it reached it.
        assert_eq!(said, usize::try_from(BURST + 1).unwrap_or(0));
        journal.record_at(&Entry::new(Priority::Info, "later"), start + INTERVAL * 2);
        let datagrams = received(&socket);
        assert_eq!(datagrams.len(), 2);
        assert!(datagrams[0].contains(&format!("MESSAGE_ID={}\n", ENTRIES_LEFT_OUT.id())));
        assert!(datagrams[0].contains("PRIORITY=4\n"));
        assert!(datagrams[0].contains("ATOMOS_LEFT_OUT=3\n"));
        assert!(datagrams[0].contains(&format!("CODE_LINE={}\n", location.line())));
        assert!(datagrams[0].contains(&format!(
            "MESSAGE=3 entries of {}:{} were left out in 30 s, beyond the {} a line says\n",
            location.file(),
            location.line(),
            BURST
        )));
        assert!(datagrams[1].ends_with("MESSAGE=later\n"));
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
            let entry = Entry::new(Priority::Debug, "a frame's record");
            looping = Some(entry.location);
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
        let location = looping.unwrap_or_else(|| panic!("the loop ran"));
        assert_eq!(said.len(), usize::try_from(BURST + 1).unwrap_or(0));
        let reached = &said[said.len() - 1];
        assert!(reached.contains(&format!("MESSAGE_ID={}\n", SHARE_REACHED.id())));
        assert!(reached.contains("PRIORITY=4\n"));
        assert!(reached.contains(&format!("CODE_LINE={}\n", location.line())));
        assert!(reached.ends_with(&format!(
            "MESSAGE={}:{} said the {BURST} entries a line says in 30 s; what it says in the 20 s \
             left of them is left out and counted\n",
            location.file(),
            location.line(),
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
            journal.record_at(&Entry::new(Priority::Info, "late"), now);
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
            let entry = Entry::new(Priority::Debug, "a frame's record");
            looping = Some(entry.location);
            journal.record_at(&entry, start);
            let _ = received(&socket);
        }
        let location = looping.unwrap_or_else(|| panic!("the loop ran"));
        journal.flush_at(start + INTERVAL / 3);
        let datagrams = received(&socket);
        assert_eq!(datagrams.len(), 1);
        assert!(datagrams[0].contains(&format!("MESSAGE_ID={}\n", ENTRIES_LEFT_OUT.id())));
        assert!(datagrams[0].contains("ATOMOS_LEFT_OUT=4\n"));
        assert!(datagrams[0].ends_with(&format!(
            "MESSAGE=4 entries of {}:{} were left out in 10 s, beyond the {BURST} a line says\n",
            location.file(),
            location.line(),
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
            journal.say(Priority::Info, text);
        }
        #[track_caller]
        fn over<J: Journal>(journal: &mut J, text: &str) {
            journal.say(Priority::Info, text);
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
                text.ends_with("<6>quiet\n"),
                "{}",
                &text[text.len() - 300..]
            );
            assert_eq!(
                text.matches("<6>loud\n").count(),
                usize::try_from(BURST).unwrap_or(0)
            );
            assert_eq!(text.matches("[share-reached]").count(), 1);
        }
    }

    /// A named journal begins each message with the program's name and
    /// keeps everything else of the entry -- its priority, its fields and
    /// the place that made it, a deferred line's too (oracle: decision 0256
    /// §3, amended 2026-12-28; `sd-daemon(3)`'s `<N>` prefix).
    #[test]
    fn a_named_journal_says_the_name_first_and_keeps_the_place() {
        let mut named = Named {
            name: "atomos-test: ",
            journal: Recording::default(),
        };
        let made = Deferred::new(Priority::Warning, "made earlier");
        named.say(Priority::Info, "said now");
        let here = std::panic::Location::caller().line() - 1;
        named.record(&made.entry());
        let fields = [(FieldName::new("ATOMOS_X"), "1")];
        named.record(&Entry::new(Priority::Notice, "a field").with(&fields));
        let said = &named.journal.entries;
        assert_eq!(
            said.iter()
                .map(|entry| (entry.priority, entry.text.as_str()))
                .collect::<Vec<_>>(),
            [
                (Priority::Info, "atomos-test: said now"),
                (Priority::Warning, "atomos-test: made earlier"),
                (Priority::Notice, "atomos-test: a field"),
            ]
        );
        assert_eq!(said[0].line, Some(here));
        assert_eq!(said[1].line, Some(made.location.line()));
        assert_eq!(said[2].fields, [("ATOMOS_X".to_owned(), "1".to_owned())]);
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
                &Entry::new(Priority::Info, "a secret handed out").audited(),
                start,
            );
            said += received(&socket).len();
        }
        assert_eq!(said, usize::try_from(BURST + 3).unwrap_or(0));
        journal.record_at(&Entry::new(Priority::Info, "and an ordinary one"), start);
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
        journal.record(&Entry::new(Priority::Info, "said anyway"));
        assert_eq!(stream.text(), "<6>said anyway\n");
        standard.record(&Entry::new(Priority::Info, "and on standard error"));
        assert!(System::to(&path, "atomos-test").is_err());
        assert!(format!("{journal:?}").starts_with("System { native: Some("));
    }

    /// A program that keeps the stream says a plain line there as text, and
    /// an entry of the catalogue, or one with fields of its own, to
    /// journald's socket, which alone carries them; with no socket, as text.
    /// Technique: partition of the entry (plain, an identity, fields alone)
    /// by the socket (there, not there). Oracle: what arrives on the socket
    /// and on the stream (decision 0256, `Entry::text` keeping no field).
    #[test]
    fn a_kept_stream_takes_plain_lines_and_the_socket_takes_what_text_cannot_carry() {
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
        journal.stream_kept = true;
        let own = [(FieldName::new("ATOMOS_OWN"), "value")];
        journal.write(&Entry::new(Priority::Info, "plain"));
        journal.write(&Entry::new(Priority::Notice, "catalogued").of(&ENTRIES_LEFT_OUT));
        journal.write(&Entry::new(Priority::Info, "fielded").with(&own));
        assert_eq!(stream.text(), "<6>plain\n");
        let datagrams = received(&socket);
        assert_eq!(datagrams.len(), 2, "{datagrams:?}");
        assert!(datagrams[0].contains(&format!("MESSAGE_ID={}\n", ENTRIES_LEFT_OUT.id())));
        assert!(datagrams[0].ends_with("MESSAGE=catalogued\n"));
        assert!(datagrams[1].contains("ATOMOS_OWN=value\n"));
        assert!(datagrams[1].ends_with("MESSAGE=fielded\n"));
        // Without the socket, the stream takes it all, as text.
        let stream = Kept::default();
        let mut without = System::over(None, "atomos-test".to_owned(), Box::new(stream.clone()));
        without.stream_kept = true;
        without.write(&Entry::new(Priority::Notice, "catalogued").of(&ENTRIES_LEFT_OUT));
        assert_eq!(stream.text(), "<5>[entries-left-out] catalogued\n");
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

    #[test]
    fn a_stream_takes_an_entry_as_its_text() {
        let mut stream = Vec::new();
        stream.record(&Entry::new(Priority::Warning, "a\nb"));
        assert_eq!(stream, b"<4>a\n<4>b\n");
    }
}
