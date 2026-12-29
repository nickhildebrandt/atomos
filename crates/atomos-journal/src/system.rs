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
//! `JOURNAL_STREAM` is how systemd tells a program that its standard error
//! is the journal (`systemd.exec(5)`): the device and inode of the stream,
//! which the program compares with its own standard error's, so that a
//! program whose standard error was handed elsewhere does not write past it
//! into the journal. Where journald's socket cannot be reached -- a unit
//! without `AF_UNIX`, or one whose root does not hold `/run/systemd` -- the
//! entry is written as text, which the stream takes with its priority.
//!
//! A program whose confinement allows it no call of a socket's, and whose
//! entries must keep their fields, is handed a socket connected to
//! journald and says on it by `write(2)` alone, never waiting
//! ([`System::on`]): the one writer of the native protocol for every
//! program, whichever way its socket came.

use std::fmt::Display;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::linux::fs::MetadataExt as _;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Instant;

use atomos_syscall::net::{AddressFamily, SocketType};

use crate::Priority;
use crate::entry::{Entry, FieldName};
use crate::life::Life;
use crate::limit::{LeftOut, Limiter, Line};
use crate::message::journal::{ENTRIES_DROPPED, ENTRIES_LEFT_OUT};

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

/// The field an [`ENTRIES_DROPPED`] entry counts in.
const DROPPED: FieldName = FieldName::new("ATOMOS_DROPPED");

/// What the kernel keeps of a datagram socket's send buffer from the
/// datagram itself: one longer than the buffer less these bytes is refused
/// (`EMSGSIZE`; `net/unix/af_unix.c`, `unix_dgram_sendmsg`).
const KEPT_BY_THE_KERNEL: usize = 32;

/// journald's socket, connected, as a journal says its entries on it: each
/// one datagram of the native protocol, written by `write(2)` -- the one
/// call a confined program may be allowed on this descriptor alone, where
/// `send(2)` is a socket's own.
#[derive(Debug)]
struct Native {
    /// The socket, written as a file.
    socket: File,
    /// For a socket the program was handed ([`System::on`]), the longest
    /// datagram it takes -- its send buffer less what the kernel keeps, as
    /// it stood when the journal was made --, which each entry is held to
    /// ([`Entry::native_within`]); none for one the journal connected
    /// itself, whose entry too long for it goes to the stream whole.
    room: Option<usize>,
    /// The entries a full socket did not take since the last that it did,
    /// counted to be said.
    dropped: u64,
    /// Why the socket refused for good -- its peer gone, as journald's
    /// socket is once its socket unit stops --, where it did.
    severed: Option<io::Error>,
}

/// What became of an entry written to journald's socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Written {
    /// The socket took it.
    Taken,
    /// The socket was full and did not wait: the entry is dropped and
    /// counted, and goes nowhere else, as standard error, journald's
    /// stream, would wait in the socket's place.
    Dropped,
    /// It is left to the stream: the socket is severed or refused it, or
    /// its room holds no datagram of it.
    Left,
}

impl Native {
    /// `socket`, a datagram socket the journal connected to journald.
    fn connected(socket: UnixDatagram) -> Self {
        Self {
            socket: File::from(OwnedFd::from(socket)),
            room: None,
            dropped: 0,
            severed: None,
        }
    }

    /// `socket`, a datagram socket connected to journald that the program
    /// was handed, with the room its send buffer gives a datagram.
    fn handed(socket: OwnedFd) -> Result<Self, io::Error> {
        let buffer = atomos_syscall::net::sockopt::socket_send_buffer_size(&socket)
            .map_err(io::Error::from)?;
        Ok(Self {
            socket: File::from(socket),
            room: Some(buffer.saturating_sub(KEPT_BY_THE_KERNEL)),
            dropped: 0,
            severed: None,
        })
    }

    /// `entry`'s datagram as `identifier`'s, held to the socket's room
    /// where it has one.
    fn framed(&self, entry: &Entry<'_>, identifier: &str) -> Option<Vec<u8>> {
        match self.room {
            Some(room) => entry.native_within(identifier, room),
            None => Some(entry.native(identifier)),
        }
    }

    /// `entry` written as `identifier`'s, after the count of the entries
    /// dropped before it where any were: an entry the full socket does not
    /// take is counted, the count's own entry is not.
    fn write(&mut self, entry: &Entry<'_>, identifier: &str) -> Written {
        if self.severed.is_some() {
            return Written::Left;
        }
        if self.dropped > 0 {
            match self.write_dropped(identifier) {
                Written::Taken => self.dropped = 0,
                Written::Dropped => {
                    self.dropped += 1;
                    return Written::Dropped;
                }
                Written::Left => return Written::Left,
            }
        }
        let written = self
            .framed(entry, identifier)
            .map_or(Written::Left, |datagram| self.datagram(&datagram));
        if written == Written::Dropped {
            self.dropped += 1;
        }
        written
    }

    /// The count of the entries dropped, written as `identifier`'s.
    fn write_dropped(&mut self, identifier: &str) -> Written {
        dropped(self.dropped, |said| {
            self.framed(said, identifier)
                .map_or(Written::Left, |datagram| self.datagram(&datagram))
        })
    }

    /// `datagram` written: taken; dropped where the socket is full and
    /// does not wait; left to the stream, and the socket severed for good,
    /// where its peer is gone; and where it refused the datagram otherwise,
    /// dropped on a handed socket -- its stream, journald's, waits where
    /// the socket did not -- and left to the stream on one of the journal's
    /// own.
    fn datagram(&mut self, datagram: &[u8]) -> Written {
        match (&self.socket).write(datagram) {
            Ok(_) => Written::Taken,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Written::Dropped,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::NotConnected
                        | io::ErrorKind::BrokenPipe
                ) =>
            {
                self.severed = Some(error);
                Written::Left
            }
            Err(_) if self.room.is_some() => Written::Dropped,
            Err(_) => Written::Left,
        }
    }
}

/// The entry that says `count` entries were dropped, handed to `say`.
fn dropped<R>(count: u64, say: impl FnOnce(&Entry<'_>) -> R) -> R {
    let count = count.to_string();
    let text = format!(
        "{count} entries were dropped: journald's socket was full, and the program does not wait \
         for it"
    );
    let fields = [(DROPPED, count.as_str())];
    say(&Entry::new(Priority::Warning, &ENTRIES_DROPPED, &text).with(&fields))
}

/// Where a program's entries go.
pub trait Journal {
    /// Says `entry`.
    fn record(&mut self, entry: &Entry<'_>);
}

impl dyn Journal + '_ {
    /// Says `text`, an instance of the catalogue's `message`, at `priority`,
    /// from the line that calls it: how a program that hands its journal
    /// through its code says an entry (CONTRIBUTING §5d rule 27), as
    /// [`say`] does for the process.
    #[track_caller]
    pub fn say(
        &mut self,
        priority: Priority,
        message: &'static atomos_catalogue::Entry,
        text: impl Display,
    ) {
        let text = text.to_string();
        self.record(&Entry::new(priority, message, &text));
    }
}

impl dyn Journal + Send + '_ {
    /// The one `say` of a journal threads share, under their lock: the
    /// `say` of a `dyn Journal`, which a `dyn Journal + Send` is not, as
    /// it is.
    #[track_caller]
    pub fn say(
        &mut self,
        priority: Priority,
        message: &'static atomos_catalogue::Entry,
        text: impl Display,
    ) {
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
    native: Option<Native>,
    /// The life the journal follows, the process's own: an entry without
    /// fields of its own goes to the socket until it stops. None for a journal sent to a socket
    /// its caller named ([`System::to`]) or handed ([`System::on`]), which takes them all.
    life: Option<&'static Life>,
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
            Some(Native::connected(connected(socket)?)),
            identifier.to_owned(),
            Box::new(Stream),
        ))
    }

    /// A journal that says each entry as `identifier`'s on `socket`, a
    /// datagram socket connected to journald that the program was handed
    /// -- systemd connects one for a unit's `OpenFile=` before the program
    /// runs --, by `write(2)` on that descriptor alone, so that a program
    /// whose confinement allows it no call of a socket's says its entries
    /// with their fields, which standard error, journald's stream, drops.
    ///
    /// It never waits: the socket is made not to wait here, before any
    /// confinement forbids it; an entry the full socket does not take --
    /// journald busy, or restarting while its socket unit holds the socket
    /// -- is dropped and counted, and the count said once as the socket
    /// takes an entry again ([`System::say_dropped`]). Each datagram is held
    /// to the room the socket's send buffer gives one
    /// ([`Entry::native_within`]): no memory file carries a longer entry
    /// on a handed socket, as systemd's own client does, so the entry's
    /// message is cut, by its own word. Where journald's socket is gone --
    /// its socket unit stopped, a new socket at its path --, the journal is
    /// severed ([`System::severed`]) and says the rest on standard error: a
    /// program whose entries must keep their fields ends then, so that its
    /// manager starts it anew, connected to the socket that stands.
    ///
    /// # Errors
    ///
    /// Where `socket` is no datagram socket, or its flags or its send
    /// buffer could not be set or read.
    pub fn on(socket: OwnedFd, identifier: &str) -> Result<Self, io::Error> {
        let kind = atomos_syscall::net::sockopt::socket_type(&socket).map_err(io::Error::from)?;
        let domain =
            atomos_syscall::net::sockopt::socket_domain(&socket).map_err(io::Error::from)?;
        let socket = UnixDatagram::from(socket);
        if kind != SocketType::DGRAM || domain != AddressFamily::UNIX || socket.peer_addr().is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the journal's descriptor is no datagram socket of this machine connected to a peer",
            ));
        }
        socket.set_nonblocking(true)?;
        Ok(Self::over(
            Some(Native::handed(OwnedFd::from(socket))?),
            identifier.to_owned(),
            Box::new(Stream),
        ))
    }

    fn over(native: Option<Native>, identifier: String, stream: Box<dyn Journal + Send>) -> Self {
        Self {
            native,
            life: None,
            identifier,
            limiter: Limiter::default(),
            stream,
        }
    }

    /// Says `entry` to journald, or where it does not go there, to its
    /// stream -- but for an entry a full socket that does not wait
    /// dropped, which is counted ([`System::on`]). Where the socket was
    /// severed with entries dropped, their count goes to the stream first.
    /// An entry the stream carries whole -- one without fields of its own,
    /// its message named before its text -- goes to the stream once the
    /// process stops, so that journald keeps its unit though the process
    /// ends at once.
    fn write(&mut self, entry: &Entry<'_>) {
        let whole_on_the_stream = entry.fields.is_empty();
        if let Some(native) = &mut self.native
            && !(whole_on_the_stream && self.life.is_some_and(Life::stopping))
        {
            if native.write(entry, &self.identifier) != Written::Left {
                return;
            }
            if native.severed.is_some() && native.dropped > 0 {
                dropped(native.dropped, |said| self.stream.record(said));
                native.dropped = 0;
            }
        }
        self.stream.record(entry);
    }

    /// Says how many entries a full socket dropped since it last took one,
    /// where any were and it takes the count now: for a program that says
    /// nothing for a while after its socket was full, called at its own
    /// pace -- each second of a serving loop's --, so that the count is said
    /// when the socket has room again, not at the next entry.
    pub fn say_dropped(&mut self) {
        if let Some(native) = &mut self.native
            && native.dropped > 0
            && native.severed.is_none()
            && native.write_dropped(&self.identifier) == Written::Taken
        {
            native.dropped = 0;
        }
    }

    /// Why journald's socket refused this journal for good -- its peer
    /// gone, as journald's socket is once its socket unit stops and a new
    /// one stands at its path; a restart of journald alone keeps the socket
    /// --, where it did: from then on its entries go to standard error,
    /// without their fields.
    #[must_use]
    pub fn severed(&self) -> Option<&io::Error> {
        self.native
            .as_ref()
            .and_then(|native| native.severed.as_ref())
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
fn native(named: Option<&str>, socket: &Path) -> Option<Native> {
    if !stream_is_the_journal(named) {
        return None;
    }
    connected(socket).ok().map(Native::connected)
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
/// 0256 as amended 2026-12-26). Every other program's journal takes the
/// stream for each entry without fields of its own from when it tells its
/// service manager it stops (`STOPPING=1`, which [`crate::notify::last_words`] tells before a
/// last line).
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
pub fn say(priority: Priority, message: &'static atomos_catalogue::Entry, text: impl Display) {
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
    message: &'static atomos_catalogue::Entry,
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
    message: &'static atomos_catalogue::Entry,
    /// What was written past the last line's end.
    pending: Vec<u8>,
}

impl<'j, J: Journal + ?Sized> Lines<'j, J> {
    /// Lines said in `journal` at `priority`, each an instance of the
    /// catalogue's `message`.
    #[must_use]
    pub fn new(
        journal: &'j mut J,
        priority: Priority,
        message: &'static atomos_catalogue::Entry,
    ) -> Self {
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

#[cfg(test)]
mod tests {
    use std::io::{self, Write as _};
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::linux::fs::MetadataExt as _;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::path::Path;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Instant;

    use atomos_journal_export::Exported;

    use super::{Journal, Lines, System, native, stream_is_the_journal};
    use crate::Priority;
    use crate::entry::{Entry, FieldName, LibraryPlace};
    use crate::life::Life;
    use crate::limit::{BURST, INTERVAL};
    use crate::message::journal::{COMMAND_LINE_REFUSED, ENTRIES_DROPPED, ENTRIES_LEFT_OUT};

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
        assert!(datagrams[0].contains(&format!(
            "MESSAGE_ID={}\n",
            crate::message::id(&ENTRIES_LEFT_OUT)
        )));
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
        assert!(datagrams[0].contains(&format!(
            "MESSAGE_ID={}\n",
            crate::message::id(&ENTRIES_LEFT_OUT)
        )));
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
        assert!(datagrams[0].contains(&format!(
            "MESSAGE_ID={}\n",
            crate::message::id(&ENTRIES_LEFT_OUT)
        )));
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
            Some(super::connected(&path).map_or_else(
                |error| panic!("{}", atomos_error::said(&error)),
                super::Native::connected,
            )),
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
                Some(super::connected(&path).map_or_else(
                    |error| panic!("{}", atomos_error::said(&error)),
                    super::Native::connected,
                )),
                "atomos-test".to_owned(),
                Box::new(stream.clone()),
            )
        };
        let own = [(FieldName::new("ATOMOS_OWN"), "value")];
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

    /// A datagram socket connected to `path`, as systemd's `OpenFile=`
    /// hands a unit one, its send buffer the least the kernel gives.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test hands the writer a socket connected to its journald stand-in, as systemd's OpenFile= does (ci/datagram-senders.tsv)"
    )]
    fn handed(path: &Path) -> OwnedFd {
        let socket = UnixDatagram::unbound()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        socket
            .connect(path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // The kernel takes the least it allows for less.
        atomos_syscall::net::sockopt::set_socket_send_buffer_size(&socket, 1)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        OwnedFd::from(socket)
    }

    /// The journal [`System::on`] makes on `socket`, what it leaves to its
    /// stream kept in `stream`.
    fn on(socket: OwnedFd, stream: &Kept) -> System {
        let mut journal = System::on(socket, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        journal.stream = Box::new(stream.clone());
        journal
    }

    /// Every datagram `socket` holds, whole.
    fn datagrams(socket: &UnixDatagram) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        let mut buffer = vec![0; 1 << 17];
        while let Ok(length) = socket.recv(&mut buffer) {
            datagrams.push(buffer[..length].to_vec());
        }
        datagrams
    }

    /// `datagram` read back as journald reads it, by the one reader of its
    /// framing.
    fn entry(datagram: &[u8]) -> Exported {
        atomos_journal_export::native::read(datagram)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// `count` entries said, each of its own text, past any line's share.
    fn said(journal: &mut System, count: usize) {
        for number in 0..count {
            journal.write(&Entry::new(
                Priority::Info,
                &ENTRIES_LEFT_OUT,
                &format!("entry {number}"),
            ));
        }
    }

    /// Verifies: REQ-OBSERVE-393. Technique: boundary. Oracle: the Linux
    /// kernel, which takes a datagram as long as the journal's room on the
    /// handed socket and refuses one a byte longer; the datagram read back
    /// as journald reads it.
    /// An entry longer than the room reaches journald cut to it, its
    /// message ending in its note, never refused nor left to the stream.
    #[test]
    fn a_handed_socket_s_room_is_the_longest_datagram_the_kernel_takes() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let handed = handed(&path);
        let raw = UnixDatagram::from(
            handed
                .try_clone()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        );
        let stream = Kept::default();
        let mut journal = on(handed, &stream);
        let room = journal
            .native
            .as_ref()
            .and_then(|native| native.room)
            .unwrap_or_default();
        assert_eq!(raw.send(&vec![b'x'; room]).ok(), Some(room));
        assert_eq!(datagrams(&socket).len(), 1);
        let refused = raw.send(&vec![b'x'; room + 1]);
        assert!(refused.is_err(), "{refused:?} at {room}");
        let message = "m".repeat(room);
        journal.write(&Entry::new(Priority::Warning, &ENTRIES_LEFT_OUT, &message));
        let held = datagrams(&socket);
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].len(), room);
        let said = entry(&held[0]);
        let note = format!(" [cut: {room} bytes in all]");
        assert!(
            said.text("MESSAGE")
                .is_some_and(|text| text.starts_with('m') && text.ends_with(&note)),
            "{said:?}"
        );
        assert_eq!(stream.text(), "");
        // A field of the entry's own longer than the room goes whole or not
        // at all: the entry is said on the stream, the socket kept.
        let record = "r".repeat(room);
        let own = [(super::LEFT_OUT, record.as_str())];
        journal.write(&Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, "too wide").with(&own));
        assert_eq!(datagrams(&socket), Vec::<Vec<u8>>::new());
        assert_eq!(stream.text(), "<5>[entries-left-out] too wide\n");
        assert!(journal.severed().is_none());
    }

    /// Verifies: REQ-OBSERVE-393. Technique: state-transition. Oracle: the
    /// datagrams journald's socket holds, read back as journald reads them.
    /// A journal on a handed socket never waits: while nobody reads it --
    /// journald busy, or restarting with its socket held by its socket unit
    /// -- the entries its full socket does not take are dropped, none said
    /// on the stream; once it is read again their count is said, once, as
    /// one entry; and the next entry goes alone.
    #[test]
    fn a_full_handed_socket_drops_entries_and_says_their_count_once() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let stream = Kept::default();
        let mut journal = on(handed(&path), &stream);
        said(&mut journal, 64);
        let taken = datagrams(&socket).len();
        assert!(taken > 0 && taken < 64, "{taken}");
        assert_eq!(stream.text(), "");
        journal.say_dropped();
        journal.say_dropped();
        let counted = datagrams(&socket);
        assert_eq!(counted.len(), 1);
        let count = entry(&counted[0]);
        assert_eq!(
            count.text("MESSAGE_ID"),
            Some(crate::message::id(&ENTRIES_DROPPED).as_str())
        );
        assert_eq!(count.text("PRIORITY"), Some("4"));
        let dropped = (64 - taken).to_string();
        assert_eq!(count.text("ATOMOS_DROPPED"), Some(dropped.as_str()));
        journal.write(&Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "after"));
        let after = datagrams(&socket);
        assert_eq!(after.len(), 1);
        assert_eq!(entry(&after[0]).text("MESSAGE"), Some("after"));
        assert!(journal.severed().is_none());
    }

    /// Verifies: REQ-OBSERVE-393. Technique: state-transition. Oracle: the
    /// datagrams journald's socket holds, in their order.
    /// Entries dropped, the socket read again: the next entry is said after
    /// the count of those dropped; and where even the count finds the
    /// socket full, it is one more dropped, said later.
    #[test]
    fn the_count_of_the_dropped_goes_before_the_next_entry_the_socket_takes() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let stream = Kept::default();
        let mut journal = on(handed(&path), &stream);
        said(&mut journal, 64);
        let taken = datagrams(&socket).len();
        said(&mut journal, 64);
        let round = datagrams(&socket);
        let again = round.len();
        assert!(again > 1 && again < 64, "{again}");
        // The first the socket took again was the count of the first
        // round's, then the second round's first entry.
        let first_count = (64 - taken).to_string();
        let first = entry(&round[0]);
        assert_eq!(first.text("ATOMOS_DROPPED"), Some(first_count.as_str()));
        assert_eq!(entry(&round[1]).text("MESSAGE"), Some("entry 0"));
        journal.write(&Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "next"));
        let next = datagrams(&socket);
        assert_eq!(next.len(), 2);
        let count = entry(&next[0]);
        assert_eq!(
            count.text("MESSAGE_ID"),
            Some(crate::message::id(&ENTRIES_DROPPED).as_str())
        );
        // The second round's: of its 64, those after the count and the
        // entries the socket took.
        let second_count = (64 - (again - 1)).to_string();
        assert_eq!(count.text("ATOMOS_DROPPED"), Some(second_count.as_str()));
        assert_eq!(entry(&next[1]).text("MESSAGE"), Some("next"));
        assert_eq!(stream.text(), "");
    }

    /// Verifies: REQ-OBSERVE-393. Technique: fault-injection. Oracle: the
    /// kernel's answer, and the text the stream takes.
    /// journald's socket gone and a new one bound at its path -- its socket
    /// unit stopped and started anew, which a restart of journald alone
    /// never does --: the handed socket's next write is refused for good
    /// (`ECONNREFUSED`), the journal severed, and the count of the entries
    /// its full socket dropped and the entry said on the stream, as is
    /// every entry after; the new socket at the path hears none of them.
    #[test]
    fn a_handed_socket_whose_journald_socket_is_gone_severs_the_journal() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let stream = Kept::default();
        let mut journal = on(handed(&path), &stream);
        said(&mut journal, 64);
        drop(socket);
        std::fs::remove_file(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (anew, _) = journald(&directory);
        journal.write(&Entry::new(
            Priority::Notice,
            &ENTRIES_LEFT_OUT,
            "after its end",
        ));
        assert_eq!(
            journal.severed().map(io::Error::kind),
            Some(io::ErrorKind::ConnectionRefused)
        );
        let text = stream.text();
        assert!(text.starts_with("<4>[entries-dropped] "), "{text}");
        assert!(
            text.ends_with("<5>[entries-left-out] after its end\n"),
            "{text}"
        );
        journal.say_dropped();
        journal.write(&Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "and on"));
        assert!(
            stream
                .text()
                .ends_with("its end\n<6>[entries-left-out] and on\n")
        );
        assert_eq!(datagrams(&anew), Vec::<Vec<u8>>::new());
    }

    /// Verifies: REQ-OBSERVE-393. Technique: partition. Oracle:
    /// specification.
    /// A handed descriptor that is no datagram socket -- a stream's, whose
    /// writes journald would not read as entries -- makes no journal.
    #[test]
    fn a_handed_descriptor_that_is_no_datagram_socket_makes_no_journal() {
        let (one, _other) =
            UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let unconnected = UnixDatagram::unbound()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let internet = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for handed in [
            OwnedFd::from(one),
            OwnedFd::from(unconnected),
            OwnedFd::from(internet),
        ] {
            let refused = System::on(handed, "atomos-test").map(drop);
            assert_eq!(
                refused.map_err(|error| error.kind()),
                Err(io::ErrorKind::InvalidInput)
            );
        }
    }

    /// Verifies: REQ-OBSERVE-393. Technique: fault-injection. Oracle: the
    /// kernel's refusal (`EPERM`: journald's socket connected to another,
    /// so that it takes no datagram of this one) and the stream's text.
    /// A handed socket that refuses an entry for another reason than a full
    /// queue or a peer gone drops it, counted to be said, and never falls
    /// back to the stream, which would wait where the socket did not.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test connects its journald stand-in to another socket, so that the kernel refuses the writer's entries (ci/datagram-senders.tsv)"
    )]
    fn a_handed_socket_that_refuses_an_entry_otherwise_drops_it_counted() {
        let directory = temporary();
        let (socket, path) = journald(&directory);
        let stream = Kept::default();
        let mut journal = on(handed(&path), &stream);
        let other = directory.path().join("other");
        let _other = UnixDatagram::bind(&other)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        socket
            .connect(&other)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        said(&mut journal, 3);
        assert_eq!(stream.text(), "");
        assert!(journal.severed().is_none());
        assert_eq!(datagrams(&socket), Vec::<Vec<u8>>::new());
        assert_eq!(
            journal.native.as_ref().map(|native| native.dropped),
            Some(3)
        );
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
}
