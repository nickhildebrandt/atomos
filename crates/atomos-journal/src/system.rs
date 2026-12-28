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
//! told its service manager ([`crate::life`]): a plain line goes by the
//! native protocol until the process tells it stops (`STOPPING=1`), and as
//! text on the stream from then on, where journald keeps its unit though
//! the process has ended; an entry of the catalogue, or one with fields of
//! its own, always goes by the native protocol, which alone carries them.
//! A program that keeps the stream ([`keep_the_stream`]) writes its plain
//! lines there all its life; one that confines itself to its standard
//! error ([`before_confinement`]) writes every entry there.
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
use crate::life::Life;
use crate::limit::{LeftOut, Limiter};
use crate::message::ENTRIES_LEFT_OUT;

/// The socket journald takes native entries on.
pub const SOCKET: &str = "/run/systemd/journal/socket";

/// The field an [`ENTRIES_LEFT_OUT`] entry counts in.
const LEFT_OUT: FieldName = FieldName::new("ATOMOS_LEFT_OUT");

/// Where a program's entries go.
pub trait Journal {
    /// Says `entry`.
    fn record(&mut self, entry: &Entry<'_>);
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
    /// The life the journal follows, the process's own: its plain lines go
    /// to the socket until it stops. None for a journal sent to a socket
    /// its caller named ([`System::to`]), which takes them all.
    life: Option<&'static Life>,
    /// Whether the program keeps the stream ([`keep_the_stream`]): its
    /// plain lines go there as text all its life, and only an entry the
    /// stream cannot carry whole goes to the socket.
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
            .field("life", &self.life)
            .field("stream_kept", &self.stream_kept)
            .field("identifier", &self.identifier)
            .field("limiter", &self.limiter)
            .finish_non_exhaustive()
    }
}

impl System {
    /// The process's journal, as its environment and standard error say,
    /// following the life the process tells ([`crate::life::PROCESS`]).
    fn of_the_process() -> Self {
        let named = std::env::var("JOURNAL_STREAM").ok();
        Self {
            life: Some(&crate::life::PROCESS),
            ..Self::over(
                native(named.as_deref(), Path::new(SOCKET)),
                program(),
                Box::new(Stream),
            )
        }
    }

    /// The journal of a process that keeps the stream ([`keep_the_stream`]):
    /// a plain line as text on standard error, an entry with an identity or
    /// fields to journald's socket where the stream is journald's, as the
    /// environment says.
    fn keeping_the_stream() -> Self {
        Self {
            stream_kept: true,
            ..Self::of_the_process()
        }
    }

    /// The journal of a process that confines itself to writing its
    /// standard error alone ([`before_confinement`]): every entry there as
    /// text, no socket, and no life to follow.
    fn confined() -> Self {
        Self::over(None, program(), Box::new(Stream))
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
            life: None,
            stream_kept: false,
            identifier,
            limiter: Limiter::default(),
            stream,
        }
    }

    /// Says `entry` to journald, or where it does not go there, to its
    /// stream. A plain line goes to the stream where the stream is kept --
    /// text carries all of it, and the console's copy of the stream shows
    /// it -- and once the process stops, so that journald keeps its unit
    /// though the process ends at once.
    fn write(&mut self, entry: &Entry<'_>) {
        let plain = entry.identity.is_none() && entry.fields.is_empty();
        if let Some(socket) = &self.native
            && !(plain && self.plain_by_the_stream())
            && socket.send(&entry.native(&self.identifier)).is_ok()
        {
            return;
        }
        self.stream.record(entry);
    }

    /// Whether a plain line goes by the stream: where the stream is kept,
    /// and where the journal follows a life that stops.
    fn plain_by_the_stream(&self) -> bool {
        self.stream_kept || self.life.is_some_and(Life::stopping)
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
    /// share. An audit record is said whole, and counts toward no share.
    fn record_at(&mut self, entry: &Entry<'_>, now: Instant) {
        if entry.audit {
            self.write(entry);
            return;
        }
        let (admitted, ended) = self.limiter.admit(entry.location, now);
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
#[expect(
    clippy::disallowed_methods,
    reason = "the journal's own writer connects to journald's native socket, journal logging's one sender (ci/datagram-senders.tsv)"
)]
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

/// The process's journal, made at its first entry, by [`keep_the_stream`]
/// or by [`before_confinement`].
static PROCESS: OnceLock<Mutex<System>> = OnceLock::new();

/// The process's journal, made at its first entry.
fn process() -> &'static Mutex<System> {
    PROCESS.get_or_init(|| Mutex::new(System::of_the_process()))
}

/// Makes the process's journal its standard error, as text, which journald
/// takes with each line's priority, all the process's life. Called first
/// in `main`; false where the process's journal was made before. For one
/// kind of program alone: one whose unit hands its standard error to the
/// console as well (`StandardError=journal+console`) -- the keyring, whose
/// vault that does not open says why there: journald sends to the console
/// what reaches it by the stream, and nothing that reaches it by its
/// socket. A test image has journald forward everything to the console
/// (`systemd.journald.forward_to_console`), which needs nothing of this.
///
/// Every other program's journal takes the stream where the program may
/// end at once: from when it tells its service manager it stops
/// (`STOPPING=1`, which [`crate::notify::last_words`] tells before a last
/// line).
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

/// Makes the process's journal before the process confines itself to
/// writing its standard error alone (decision 0139) -- the network
/// manager's engine, whose filter lets it open no socket, send on none but
/// its connection, and copy no descriptor: every entry goes to standard
/// error as text, all the process's life, and journald's socket is never
/// opened, nor standard error compared with `JOURNAL_STREAM` after. An
/// entry of the catalogue, or one with fields of its own, keeps its
/// identity as text (`[id] message`), and loses its fields, as text keeps
/// none. Called before the confinement; false where the process's journal
/// was made before.
pub fn before_confinement() -> bool {
    PROCESS.set(Mutex::new(System::confined())).is_ok()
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

    use super::{Journal, System, native, stream_is_the_journal};
    use crate::Priority;
    use crate::entry::{Entry, FieldName};
    use crate::life::Life;
    use crate::limit::{BURST, INTERVAL};
    use crate::message::ENTRIES_LEFT_OUT;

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
        assert_eq!(said, usize::try_from(BURST).unwrap_or(0));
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

    /// A journal that follows a life says its plain lines by the socket
    /// until the life stops -- before it serves too, with the fields the
    /// native protocol alone carries -- and by the stream once it stops; an
    /// entry of the catalogue or with fields of its own always by the
    /// socket. Technique: the state transitions of the life (starting,
    /// serving, stopping) by the partition of the entry (plain, an
    /// identity, fields alone). Oracle: what arrives on the socket and on
    /// the stream (decision 0256 §1, journald's attribution of a datagram
    /// by its sender's `/proc`).
    #[test]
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
        let own = [(FieldName::new("ATOMOS_OWN"), "value")];
        // Each stage's three entries, and the messages the socket took of
        // them, read before the next stage: a socket's queue holds a few.
        let by_the_socket = |journal: &mut System, stage: &str| -> Vec<String> {
            journal.write(&Entry::new(Priority::Info, &format!("plain {stage}")));
            journal.write(
                &Entry::new(Priority::Notice, &format!("catalogued {stage}")).of(&ENTRIES_LEFT_OUT),
            );
            journal.write(&Entry::new(Priority::Info, &format!("fielded {stage}")).with(&own));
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
            ["catalogued stopping", "fielded stopping"]
        );
        assert_eq!(stream.text(), "<6>plain stopping\n");
    }

    /// The process's journal follows the process's life, which its
    /// notifications tell; a journal sent to a named socket follows none,
    /// and takes every entry there, whatever the process told. Oracle: the
    /// journals' lives, and the datagrams of a starting process's journal.
    #[test]
    fn the_process_s_journal_follows_the_process_s_life_and_a_named_socket_s_none() {
        let process = System::of_the_process();
        assert!(
            process
                .life
                .is_some_and(|life| std::ptr::eq(life, &raw const crate::life::PROCESS)),
            "{process:?}"
        );
        assert!(System::keeping_the_stream().stream_kept);
        // A confined process's journal opens no socket and follows nothing:
        // its filter would end it at the first datagram (decision 0139).
        let confined = System::confined();
        assert!(
            confined.native.is_none() && confined.life.is_none() && !confined.stream_kept,
            "{confined:?}"
        );
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let mut named = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(named.life.is_none());
        named.record(&Entry::new(Priority::Info, "said there"));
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

    #[test]
    fn a_stream_takes_an_entry_as_its_text() {
        let mut stream = Vec::new();
        stream.record(&Entry::new(Priority::Warning, "a\nb"));
        assert_eq!(stream, b"<4>a\n<4>b\n");
    }
}
