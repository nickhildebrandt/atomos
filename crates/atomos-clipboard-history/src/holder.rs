// SPDX-License-Identifier: Apache-2.0

//! The holder on the compositor's socket: a Wayland client of the clipboard
//! history's role, which reads each copy it is told through its
//! data-control device (`ext-data-control-v1`) and hands the compositor a
//! source of its own as the copy's stand-in (`atomos_clipboard_history_v1`),
//! as [`crate::keeping`] says.
//!
//! One thread, one loop: the compositor's connection, the pipe of the copy
//! being read and the descriptors a paste is written into are waited on
//! together by `poll(2)`, and each is read or written only once the kernel
//! says it can be -- a program that never sends, or never reads, holds no
//! other copy back. A paste's descriptor is the pasting program's, which
//! may hold it too or be no pipe at all, so it is made non-blocking before
//! anything is written: a write takes what fits and never waits. It is
//! written at most [`ATOMIC_WRITE`] bytes at a time. A paste being written
//! ends with the source it is of: what the compositor cancels -- at the
//! lock, a new copy, a secret's mark -- is written no further than the
//! chunk of the turn that hears it. What cannot fail but by a fault of the
//! machine -- a pipe not made, a pipe `poll(2)` said was readable not read
//! -- ends the program, whose unit starts it again. Each turn waits no
//! longer than the next beat of its watchdog (`Heartbeat`), which the loop
//! tells; a wait a signal's handler interrupts is a turn with nothing ready,
//! and the next waits with the time left to the beat, never the whole of it.

use std::convert::Infallible;
use std::fs::File;
use std::io::{ErrorKind, PipeReader, Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_journal::message::clipboard_history::{
    CLIPBOARD_HISTORY_COPY_GIVEN, CLIPBOARD_HISTORY_COPY_NOT_KEPT, CLIPBOARD_HISTORY_PASTE_REFUSED,
};
use atomos_journal::notify::{Heartbeat, Supervisor};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::atomos_clipboard_history::client::atomos_clipboard_history_v1::{
    self, AtomosClipboardHistoryV1,
};
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_device_v1::{
    self, ExtDataControlDeviceV1,
};
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_manager_v1::ExtDataControlManagerV1;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_offer_v1::{
    self, ExtDataControlOfferV1,
};
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_source_v1::{
    self, ExtDataControlSourceV1,
};
use wayland_client::backend::{ReadEventsGuard, WaylandError};
use wayland_client::globals::{GlobalList, GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle, delegate_noop};

use crate::keeping::{Action, Keeping, TEXT_TYPES, Text, Unkept};

/// The most bytes written to a pipe at once: POSIX's `PIPE_BUF`, which a pipe
/// `poll(2)` says is writable takes whole.
pub const ATOMIC_WRITE: usize = 4096;

/// The most pastes written at once: one more is refused, its descriptor
/// closed unwritten, so that programs that ask and never read hold no more
/// than this many descriptors, and a paste under way is never cut short.
pub const WRITES: usize = 16;

/// The versions bound: each global's first, its only one.
const VERSION: u32 = 1;

/// Why the holder could not start or stopped. Each ends the program, whose
/// unit starts it again; what it held goes with it, so nothing is kept
/// that it could not account for.
///
/// A copy passes through the holder, so no error of the Wayland library's
/// is held as a cause: one may say what it was handed, and the chain said
/// would carry it to the journal (CONTRIBUTING.md §6, secret causes). Each
/// says in its own words what failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No connection to the compositor's socket that the environment names.
    #[error("the compositor's socket could not be connected to")]
    Connect,
    /// The registry's globals could not be read.
    #[error("the compositor's globals could not be read")]
    Globals,
    /// A global of the history's role is not shown: the compositor grants
    /// it to the history's own unit alone.
    #[error(
        "the compositor shows no {0}: it grants the clipboard history's role to its own unit alone"
    )]
    Ungranted(&'static str),
    /// The connection failed or the compositor ended it.
    #[error("the compositor's connection ended")]
    Dispatch,
    /// The connection could not be read or written.
    #[error("the compositor's connection failed")]
    Connection,
    /// The descriptors could not be waited on.
    #[error("the connection and the pipes could not be waited on")]
    Poll(#[source] atomos_syscall_process::Errno),
    /// No pipe could be made to read a copy through.
    #[error("no pipe could be made to read a copy through")]
    Pipe(#[source] std::io::Error),
    /// The pipe of a copy could not be read, which `poll(2)` said could be.
    #[error("the pipe of a copy could not be read")]
    Copy(#[source] std::io::Error),
    /// The compositor's seat went: the data-control device is finished.
    #[error("the seat the history reads is gone")]
    Finished,
}

/// A paste being written: of which source, where to, what, and how far.
#[derive(Debug)]
struct Write {
    source: ExtDataControlSourceV1,
    to: File,
    bytes: Text,
    at: usize,
}

impl Write {
    /// At most [`ATOMIC_WRITE`] more bytes written: whether the paste goes on
    /// -- bytes are left, or the write is to be tried again -- or ends,
    /// written whole or its reader gone ([`written_to`]).
    fn written(&mut self) -> bool {
        written_to(&mut self.to, self.bytes.expose_secret(), &mut self.at)
    }
}

/// At most [`ATOMIC_WRITE`] more of `bytes`, from `at`, written to `to`,
/// and `at` moved past what was: whether the paste goes on -- bytes are
/// left, or the write is to be tried again (`EINTR`, `EAGAIN`) -- or ends,
/// written whole or its reader gone (`EPIPE`, any other error).
fn written_to(to: &mut File, bytes: &[u8], at: &mut usize) -> bool {
    let end = (*at + ATOMIC_WRITE).min(bytes.len());
    match to.write(&bytes[*at..end]) {
        Ok(written) => {
            *at += written;
            *at < bytes.len()
        }
        Err(error) => matches!(error.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock),
    }
}

/// What the compositor's events act on.
#[derive(Debug)]
struct State {
    keeping: Keeping<ExtDataControlOfferV1, ExtDataControlSourceV1>,
    manager: ExtDataControlManagerV1,
    history: AtomosClipboardHistoryV1,
    /// The reading end of the pipe the copy being read comes through.
    reader: Option<PipeReader>,
    writes: Vec<Write>,
    /// Why the holder ends, once an event's act failed or the seat went.
    ended: Option<Error>,
    /// The queue's handle, which the holder's sources are made on.
    handle: QueueHandle<Self>,
}

/// The holder: its connection, its queue and its state.
#[derive(Debug)]
pub struct Holder {
    connection: Connection,
    queue: EventQueue<State>,
    state: State,
    /// Whether requests wait for room on the socket: the connection is then
    /// waited on to be written too.
    unflushed: bool,
    /// Kept bound: the device is of it.
    _seat: WlSeat,
    _device: ExtDataControlDeviceV1,
}

/// The global `I` of `globals` bound on `handle`, or the holder not granted
/// it, by its interface's `name`.
fn bound<I>(
    globals: &GlobalList,
    handle: &QueueHandle<State>,
    name: &'static str,
) -> Result<I, Error>
where
    I: Proxy + 'static,
    State: Dispatch<I, ()>,
{
    globals
        .bind(handle, VERSION..=VERSION, ())
        .or(Err(Error::Ungranted(name)))
}

impl Holder {
    /// The holder on `connection`: the seat, data-control's manager and its
    /// device, and the history's own global bound.
    ///
    /// # Errors
    ///
    /// [`Error::Globals`] where the registry cannot be read,
    /// [`Error::Ungranted`] where the history's globals are not shown.
    pub fn new(connection: Connection) -> Result<Self, Error> {
        let (globals, queue) = registry_queue_init::<State>(&connection).or(Err(Error::Globals))?;
        let handle = queue.handle();
        let seat: WlSeat = bound(&globals, &handle, "wl_seat")?;
        let manager: ExtDataControlManagerV1 =
            bound(&globals, &handle, "ext_data_control_manager_v1")?;
        let history: AtomosClipboardHistoryV1 =
            bound(&globals, &handle, "atomos_clipboard_history_v1")?;
        let device = manager.get_data_device(&seat, &handle, ());
        Ok(Self {
            connection,
            queue,
            unflushed: false,
            state: State {
                keeping: Keeping::default(),
                manager,
                history,
                reader: None,
                writes: Vec::new(),
                ended: None,
                handle,
            },
            _seat: seat,
            _device: device,
        })
    }

    /// Serves until the connection ends, or the holder cannot go on,
    /// telling `supervisor` it is alive at every beat of its watchdog
    /// (D-20261224-1434-20).
    ///
    /// # Errors
    ///
    /// As [`Self::turn`]: the only way it returns.
    pub fn run(&mut self, supervisor: &mut dyn Supervisor) -> Result<Infallible, Error> {
        let mut heartbeat = Heartbeat::of(supervisor, Instant::now());
        loop {
            let now = Instant::now();
            heartbeat.beat(supervisor, now);
            self.turn(heartbeat.due_in(now))?;
        }
    }

    /// One turn: what was told acted on, the requests sent, and the
    /// connection and the pipes waited on until one of them can be read or
    /// written, which is then -- or `within` has passed, where it is given,
    /// or a signal's handler interrupted the wait.
    ///
    /// # Errors
    ///
    /// [`Error::Dispatch`] or [`Error::Connection`] where the connection
    /// fails, [`Error::Finished`] where the seat went, [`Error::Pipe`] or
    /// [`Error::Copy`] where a copy's pipe cannot be made or read,
    /// [`Error::Poll`] where nothing can be waited on.
    pub fn turn(&mut self, within: Option<Duration>) -> Result<(), Error> {
        self.acted()?;
        // Nothing is queued once acted on, so a read is always prepared.
        self.queue
            .prepare_read()
            .map_or(Ok(()), |guard| self.waited(guard, within))
    }

    /// The rest of a turn: the connection, read under `guard`, and the
    /// pipes waited on, `within` at most, and what is ready read or
    /// written.
    fn waited(&mut self, guard: ReadEventsGuard, within: Option<Duration>) -> Result<(), Error> {
        let (connection_ready, reader_ready, writable) = {
            let connection = guard.connection_fd();
            let mut wanted = PollFlags::IN;
            wanted.set(PollFlags::OUT, self.unflushed);
            let mut asked = vec![PollFd::new(&connection, wanted)];
            if let Some(reader) = &self.state.reader {
                asked.push(PollFd::new(reader, PollFlags::IN));
            }
            for write in &self.state.writes {
                asked.push(PollFd::new(&write.to, PollFlags::OUT));
            }
            let bound = within.map(Timespec::from);
            interrupted_as_none(poll(&mut asked, bound.as_ref())).map_err(Error::Poll)?;
            let ready: Vec<PollFlags> = asked.iter().map(PollFd::revents).collect();
            let reader = usize::from(self.state.reader.is_some());
            (
                !ready[0].is_empty(),
                reader == 1 && !ready[1].is_empty(),
                ready[1 + reader..].to_vec(),
            )
        };
        if connection_ready {
            blocked(guard.read())?;
        } else {
            drop(guard);
        }
        if reader_ready {
            self.state.read_copy()?;
        }
        self.state.write_pastes(&writable);
        self.acted()
    }

    /// What was told acted on, and the requests that made sent: at the end
    /// of a turn as at its start, so that a turn that returns has said all
    /// it did.
    fn acted(&mut self) -> Result<(), Error> {
        self.queue
            .dispatch_pending(&mut self.state)
            .or(Err(Error::Dispatch))?;
        self.state.ended.take().map_or(Ok(()), Err)?;
        self.unflushed = blocked(self.connection.flush())?;
        Ok(())
    }

    /// The bytes the holder keeps.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.state.keeping.held_bytes()
    }
}

/// Whether `result` would have blocked -- the socket not ready after all,
/// tried again at the next turn --; its error, else.
fn blocked<T>(result: Result<T, WaylandError>) -> Result<bool, Error> {
    match result {
        Ok(_) => Ok(false),
        Err(error) => would_block(&error).then_some(true).ok_or(Error::Connection),
    }
}

/// What a wait that `polled` came to: one a signal's handler interrupted
/// is a turn with nothing ready -- `poll(2)` is never restarted
/// (signal(7)) --, so that the loop beats where the beat is due before it
/// waits again, with the time left to it.
fn interrupted_as_none(polled: Result<usize, Errno>) -> Result<usize, Errno> {
    match polled {
        Err(Errno::INTR) => Ok(0),
        other => other,
    }
}

/// Whether `error` says the socket would have blocked.
fn would_block(error: &WaylandError) -> bool {
    matches!(error, WaylandError::Io(error) if error.kind() == ErrorKind::WouldBlock)
}

/// Whether `to` was made non-blocking, as a paste's descriptor is before it
/// is written.
fn nonblocking(to: &OwnedFd) -> bool {
    fcntl_getfl(to)
        .and_then(|flags| fcntl_setfl(to, flags | OFlags::NONBLOCK))
        .is_ok()
}

impl State {
    /// What [`Keeping`] said done; the copy's pipe closed once nothing is
    /// read.
    ///
    /// # Errors
    ///
    /// [`Error::Pipe`] where no pipe can be made to read a copy through.
    fn act(
        &mut self,
        actions: Vec<Action<ExtDataControlOfferV1, ExtDataControlSourceV1>>,
        handle: &QueueHandle<Self>,
    ) -> Result<(), Error> {
        for action in actions {
            match action {
                Action::Receive { offer, mime_type } => self.receive(&offer, mime_type)?,
                Action::Release(offer) => offer.destroy(),
                Action::Keep {
                    offer,
                    types,
                    bytes,
                } => {
                    let source = self.manager.create_data_source(handle, ());
                    for mime_type in types {
                        source.offer(wire(mime_type));
                    }
                    self.history.keep(&offer, &source);
                    offer.destroy();
                    atomos_journal::say(
                        Priority::Info,
                        &CLIPBOARD_HISTORY_COPY_GIVEN,
                        given(bytes.expose_secret().len()),
                    );
                    self.keeping.given(source, bytes);
                }
                Action::Forget(source) => source.destroy(),
            }
        }
        if self.keeping.read_from().is_none() {
            self.reader = None;
        }
        Ok(())
    }

    /// What an event's `actions` did; an act that failed ends the holder at
    /// the end of the dispatch.
    fn acted_on(
        &mut self,
        actions: Vec<Action<ExtDataControlOfferV1, ExtDataControlSourceV1>>,
        handle: &QueueHandle<Self>,
    ) {
        let acted = self.act(actions, handle);
        self.ended = self.ended.take().or(acted.err());
    }

    /// `offer` asked to write itself as `mime_type` into a pipe whose
    /// reading end is kept.
    fn receive(
        &mut self,
        offer: &ExtDataControlOfferV1,
        mime_type: &'static str,
    ) -> Result<(), Error> {
        let (reader, writer) = std::io::pipe().map_err(Error::Pipe)?;
        offer.receive(wire(mime_type), writer.as_fd());
        self.reader = Some(reader);
        Ok(())
    }

    /// The copy's pipe read once, in place into the copy's own buffer
    /// ([`Keeping::room`]); its end the copy given to keep.
    fn read_copy(&mut self) -> Result<(), Error> {
        let read = self
            .reader
            .as_mut()
            .zip(self.keeping.room())
            .map_or(Ok(0), |(reader, room)| reader.read(room))
            .map_err(Error::Copy)?;
        let outcome = match read {
            0 => self
                .keeping
                .ended()
                .map(|ended| ended.map(|kept| vec![kept])),
            read => self.keeping.filled(read).err().map(Err),
        };
        let handle = self.handle.clone();
        match outcome {
            None => Ok(()),
            Some(Ok(actions)) => self.act(actions, &handle),
            Some(Err((action, why))) => {
                atomos_journal::say(
                    Priority::Info,
                    &CLIPBOARD_HISTORY_COPY_NOT_KEPT,
                    unkept(why),
                );
                self.act(vec![action], &handle)
            }
        }
    }

    /// Each paste whose descriptor `writable` names written once; one
    /// written whole or whose reader went is closed.
    fn write_pastes(&mut self, writable: &[PollFlags]) {
        let mut ready = writable.iter();
        self.writes.retain_mut(|write| {
            let ready = ready.next().copied().unwrap_or_else(PollFlags::empty);
            ready.is_empty() || (ready.contains(PollFlags::OUT) && write.written())
        });
    }

    /// A paste of `source` asked into `to`: written where `source` is the
    /// holder's, fewer than [`WRITES`] are being written and `to` can be
    /// made non-blocking; else refused, `to` closed unwritten.
    fn send(&mut self, source: &ExtDataControlSourceV1, to: OwnedFd) {
        let room = self.writes.len() < WRITES;
        match self.keeping.sent(source) {
            Some(bytes) if room && nonblocking(&to) => self.writes.push(Write {
                source: source.clone(),
                to: File::from(to),
                bytes,
                at: 0,
            }),
            _ => atomos_journal::say(Priority::Warning, &CLIPBOARD_HISTORY_PASTE_REFUSED, REFUSED),
        }
    }

    /// `source` cancelled by the compositor: let go, and every paste of it
    /// being written ended.
    fn cancelled(&mut self, source: &ExtDataControlSourceV1) {
        self.writes.retain(|write| write.source != *source);
        let action = self.keeping.cancelled(source);
        let handle = self.handle.clone();
        self.acted_on(vec![action], &handle);
    }
}

/// What the journal is told of a paste refused.
const REFUSED: &str = "a paste is refused: as many as are written at once are being written, or \
                       its descriptor cannot be made non-blocking, or it is of no copy kept";

/// [`TEXT_TYPES`] as the wire carries them, each checked for a NUL as the
/// program is compiled.
const WIRED: [WireString; 3] = [
    WireString::literal(TEXT_TYPES[0]),
    WireString::literal(TEXT_TYPES[1]),
    WireString::literal(TEXT_TYPES[2]),
];

/// A type of [`TEXT_TYPES`] as the wire carries it.
fn wire(mime_type: &str) -> WireString {
    TEXT_TYPES
        .iter()
        .zip(&WIRED)
        .find(|(text, _)| **text == mime_type)
        .map_or_else(WireString::default, |(_, wired)| wired.clone())
}

/// What the journal is told of a copy read and its stand-in given: how long
/// it is, never its text. Given, not yet kept: the compositor may cancel
/// the stand-in at once, as for a copy of a program whose copies go with
/// it, which the holder hears as any cancel.
fn given(bytes: usize) -> String {
    format!("{GIVEN_SAID}: {bytes} bytes")
}

/// The beginning of the journal's line of a copy read and its stand-in
/// given.
const GIVEN_SAID: &str = "a copy is read and its stand-in given";

/// What the journal is told of a copy let go unkept.
fn unkept(why: Unkept) -> String {
    format!("a copy is not kept: {}", why.said())
}

impl Dispatch<WlRegistry, GlobalListContents> for State {
    fn event(
        _state: &mut Self,
        _registry: &WlRegistry,
        _event: wayland_client::protocol::wl_registry::Event,
        _data: &GlobalListContents,
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        // Globals that come or go later change nothing: the history's are
        // the compositor's for its whole run.
    }
}

delegate_noop!(State: ignore WlSeat);
delegate_noop!(State: ExtDataControlManagerV1);

impl Dispatch<ExtDataControlDeviceV1, ()> for State {
    fn event(
        state: &mut Self,
        _device: &ExtDataControlDeviceV1,
        event: ext_data_control_device_v1::Event,
        _data: &(),
        _connection: &Connection,
        handle: &QueueHandle<Self>,
    ) {
        let actions = match event {
            ext_data_control_device_v1::Event::DataOffer { id } => {
                state.keeping.announced(id);
                Vec::new()
            }
            ext_data_control_device_v1::Event::Selection { id } => state.keeping.selected(id),
            ext_data_control_device_v1::Event::PrimarySelection { id } => state.keeping.primary(id),
            ext_data_control_device_v1::Event::Finished => {
                let _ = state.ended.get_or_insert(Error::Finished);
                Vec::new()
            }
        };
        state.acted_on(actions, handle);
    }

    wayland_client::event_created_child!(State, ExtDataControlDeviceV1, [
        ext_data_control_device_v1::EVENT_DATA_OFFER_OPCODE => (ExtDataControlOfferV1, ()),
    ]);
}

impl Dispatch<ExtDataControlOfferV1, ()> for State {
    fn event(
        state: &mut Self,
        offer: &ExtDataControlOfferV1,
        event: ext_data_control_offer_v1::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let ext_data_control_offer_v1::Event::Offer { mime_type } = event;
        state.keeping.typed(offer, String::from(mime_type));
    }
}

impl Dispatch<ExtDataControlSourceV1, ()> for State {
    fn event(
        state: &mut Self,
        source: &ExtDataControlSourceV1,
        event: ext_data_control_source_v1::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        match event {
            ext_data_control_source_v1::Event::Send { fd, .. } => state.send(source, fd),
            ext_data_control_source_v1::Event::Cancelled => state.cancelled(source),
        }
    }
}

impl Dispatch<AtomosClipboardHistoryV1, ()> for State {
    fn event(
        state: &mut Self,
        _history: &AtomosClipboardHistoryV1,
        event: atomos_clipboard_history_v1::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let atomos_clipboard_history_v1::Event::Kept { .. } = event;
        state.keeping.kept();
    }
}

#[cfg(test)]
mod tests {
    //! Requirement: a line names what happened to a copy, never its text
    //! (the crate's documentation; decision 0256's journal). Technique:
    //! equivalence partitioning of the lines said of a copy. Oracle: the
    //! lines as written, which carry a length or a reason and no more.

    use std::fs::File;
    use std::io::Read as _;
    use std::os::fd::OwnedFd;

    use atomos_syscall_process::Errno;

    use super::{
        ATOMIC_WRITE, GIVEN_SAID, given, interrupted_as_none, nonblocking, unkept, written_to,
    };
    use crate::keeping::Unkept;

    #[test]
    fn an_interrupted_wait_is_a_turn_with_nothing_ready() {
        // Requirement: a wait a signal's handler interrupts puts off no beat
        // of the watchdog: the turn ends, and the loop beats where one is
        // due (D-20261224-1434-20; one deadline, the beat's). Technique:
        // equivalence partitioning of what `poll(2)` answers -- ready,
        // timed out, interrupted, failed. Oracle: signal(7) -- `poll` is
        // never restarted after a handler; `poll(2)`'s answers.
        assert_eq!(interrupted_as_none(Ok(2)), Ok(2));
        assert_eq!(interrupted_as_none(Ok(0)), Ok(0));
        assert_eq!(interrupted_as_none(Err(Errno::INTR)), Ok(0));
        assert_eq!(interrupted_as_none(Err(Errno::BADF)), Err(Errno::BADF));
    }

    /// A pipe: its reading end, and its writing end as the holder holds a
    /// paste's descriptor, a file.
    fn pipe() -> (std::io::PipeReader, File) {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        (reader, File::from(OwnedFd::from(writer)))
    }

    #[test]
    fn a_paste_goes_on_while_bytes_are_left_and_ends_with_its_last() {
        // Requirement: a paste is written at most `ATOMIC_WRITE` bytes at a
        // time until it is whole (the module's documentation). Technique:
        // boundary, a paste of one write and a byte more. Oracle:
        // the bytes the pipe's reader reads, and where the paste stands.
        let (mut reader, mut to) = pipe();
        let bytes = vec![b'a'; ATOMIC_WRITE + 1];
        let mut at = 0;
        assert!(written_to(&mut to, &bytes, &mut at), "one byte is left");
        assert_eq!(at, ATOMIC_WRITE);
        assert!(!written_to(&mut to, &bytes, &mut at), "the last is written");
        assert_eq!(at, bytes.len());
        drop(to);
        let mut read = Vec::new();
        reader.read_to_end(&mut read).expect("read");
        assert_eq!(read, bytes);
    }

    #[test]
    fn a_paste_whose_reader_is_gone_ends() {
        // Requirement: a paste whose reader is gone ends, written no further
        // (the module's documentation). Technique: fault-injection, the
        // reading end closed: `EPIPE` (pipe(7); the test harness, as every
        // Rust program, ignores `SIGPIPE`). Oracle: the paste ends where it
        // stood.
        let (reader, mut to) = pipe();
        drop(reader);
        let mut at = 0;
        assert!(!written_to(&mut to, b"gone", &mut at));
        assert_eq!(at, 0);
    }

    #[test]
    fn a_paste_into_a_full_pipe_is_tried_again() {
        // Requirement: a paste into a pipe that holds no more goes on, to be
        // written once its reader takes some (the module's documentation).
        // Technique: fault-injection, a non-blocking pipe filled to its
        // capacity: `EAGAIN` (pipe(7)). Oracle: the paste goes on where it
        // stood.
        let (_reader, mut to) = pipe();
        assert!(nonblocking(&OwnedFd::from(to.try_clone().expect("a copy"))));
        // Filled a write of `PIPE_BUF` bytes at a time, each taken whole or
        // not at all, until one is not: a pipe holds 64 KiB unless asked.
        let filling = vec![0; ATOMIC_WRITE];
        let full = (0..256).any(|_| {
            let mut at = 0;
            let goes_on = written_to(&mut to, &filling, &mut at);
            assert!(at == 0 || at == filling.len(), "written in part: {at}");
            goes_on
        });
        assert!(full, "the pipe took a mebibyte");
        let mut stood = 0;
        assert!(written_to(&mut to, b"more", &mut stood), "tried again");
        assert_eq!(stood, 0);
    }

    #[test]
    fn a_copy_s_line_says_its_length_or_why_and_never_its_text() {
        assert_eq!(given(11), "a copy is read and its stand-in given: 11 bytes");
        assert!(given(0).starts_with(GIVEN_SAID));
        for (why, line) in [
            (
                Unkept::TooLong,
                "a copy is not kept: it is longer than the bound",
            ),
            (
                Unkept::NotUtf8,
                "a copy is not kept: its bytes are no UTF-8",
            ),
            (Unkept::Empty, "a copy is not kept: it is empty"),
        ] {
            assert_eq!(unkept(why), line);
        }
    }
}
