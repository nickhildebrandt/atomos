// SPDX-License-Identifier: Apache-2.0

//! The holder end to end, against `atomos-wayland`'s reference compositor
//! (`reference`), which serves the clipboard, data-control and the history's
//! own global on the one selection core the compositor serves them on:
//! a program copies, the holder reads the copy and gives its stand-in,
//! the program's source goes as it does when the program closes, and the
//! copy is still pasted -- from the holder (D-20261224-1413-13).
//!
//! The compositor runs on a thread of its own, woken by its clients'
//! sockets and by an eventfd its commands come with; the holder on a
//! thread of its own, as in its program; the program that copies and
//! pastes is the test's own thread, a client of the public socket.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_clipboard_history::holder::{Error, Holder, WRITES};
use atomos_clipboard_history::keeping::KEPT_BYTES;
use atomos_clipboard_history::program::{Refused, served};
use atomos_journal::notify::Systemd;
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::access::ClientAccess;
use atomos_wayland::harness::{Act, Harness};
use atomos_wayland::seat::{KeymapFile, Repeat, SeatState};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_server::Display;
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_data_device::{self, WlDataDevice};
use wayland_client::protocol::wl_data_device_manager::WlDataDeviceManager;
use wayland_client::protocol::wl_data_offer::{self, WlDataOffer};
use wayland_client::protocol::wl_data_source::{self, WlDataSource};
use wayland_client::protocol::wl_keyboard::{self, WlKeyboard};
use wayland_client::protocol::wl_pointer::{self, WlPointer};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle, delegate_noop};

/// The text the program copies.
const COPIED: &[u8] = b"copied, and kept after its program closed";

/// The type it copies it as.
const TEXT: &str = "text/plain;charset=utf-8";

/// What the test asks of the compositor's thread.
enum Command {
    /// [`Act::Focus`]: the last surface made given the keyboard.
    Focus,
    /// The seat replaced by another, as a compositor whose seat goes does:
    /// each data-control device of the old one is told `finished`.
    SeatGone,
    /// The session locks: both selections emptied in the step the lock
    /// engages (decision 0303, item 1), as the compositor empties them.
    Lock,
    /// The compositor ends.
    End,
}

/// The compositor on a thread of its own, its commands sent with a wake.
struct Compositor {
    commands: Sender<Command>,
    wake: File,
    thread: Option<JoinHandle<()>>,
}

impl Compositor {
    /// The reference compositor serving `program`, a public client, and
    /// `history`, a client of the clipboard history's role.
    fn serving(program: UnixStream, history: UnixStream) -> Self {
        let (commands, received) = mpsc::channel();
        let wake = File::from(eventfd(0, EventfdFlags::empty()).expect("an eventfd"));
        let woken = wake.try_clone().expect("the eventfd again");
        let thread = std::thread::spawn(move || serve(program, history, &received, &woken));
        Self {
            commands,
            wake,
            thread: Some(thread),
        }
    }

    /// `command` sent, and the compositor woken for it.
    fn ask(&mut self, command: Command) {
        self.commands.send(command).expect("the compositor listens");
        self.wake
            .write_all(&1u64.to_ne_bytes())
            .expect("the compositor woken");
    }
}

impl Drop for Compositor {
    fn drop(&mut self) {
        self.ask(Command::End);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("the compositor ended");
        }
    }
}

/// The compositor's thread: its clients served until it is told to end.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn serve(program: UnixStream, history: UnixStream, commands: &Receiver<Command>, wake: &File) {
    let mut display = Display::<Harness>::new(atomos_wayland::quota::IDS).expect("a display");
    let mut harness = Harness::new(&display.handle()).expect("the reference compositor");
    let _program = display
        .handle()
        .insert_client(program, Arc::new(ClientAccess::public()))
        .expect("the program served");
    let _history = display
        .handle()
        .insert_client(
            history,
            Arc::new(ClientAccess::shell(ShellRole::ClipboardHistory)),
        )
        .expect("the history served");
    loop {
        display
            .dispatch_clients(&mut harness)
            .expect("the clients dispatched");
        display.flush_clients().expect("the clients flushed");
        {
            let clients = display.poll_fd();
            let mut asked = [
                PollFd::new(&clients, PollFlags::IN),
                PollFd::new(wake, PollFlags::IN),
            ];
            poll(&mut asked, None).expect("a wait");
            if asked[1].revents().is_empty() {
                continue;
            }
        }
        let mut count = [0; 8];
        (&*wake).read_exact(&mut count).expect("the wake read");
        for command in commands.try_iter() {
            match command {
                Command::Focus => harness.act(Act::Focus),
                Command::SeatGone => {
                    harness.seat = SeatState::new::<Harness>(
                        &display.handle(),
                        WireString::literal("seat0"),
                        KeymapFile::new("xkb_keymap { a test's };").expect("a keymap"),
                        Repeat {
                            rate: 33,
                            delay: 500,
                        },
                        Arc::clone(&harness.serials),
                    );
                }
                Command::Lock => harness.seat.unset_selections(),
                Command::End => return,
            }
        }
    }
}

/// What the program heard.
#[derive(Debug, Default)]
struct Heard {
    /// The latest serial of an enter, the keyboard's or the pointer's:
    /// the compositor grants a selection for its latest serial alone.
    entered: Option<u32>,
    /// Each selection it was told, in order: an offer, or none.
    selections: Vec<Option<WlDataOffer>>,
    /// The types told of each offer.
    types: Vec<(WlDataOffer, String)>,
    /// How often its copy was written for a reader.
    sent: usize,
    /// What it copies.
    copy: &'static [u8],
    /// Whether the pointer entered its surface.
    pointed: bool,
}

impl Dispatch<WlRegistry, GlobalListContents> for Heard {
    fn event(
        _state: &mut Self,
        _registry: &WlRegistry,
        _event: wayland_client::protocol::wl_registry::Event,
        _data: &GlobalListContents,
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
    }
}

delegate_noop!(Heard: ignore WlSeat);
delegate_noop!(Heard: WlCompositor);
delegate_noop!(Heard: ignore WlSurface);
delegate_noop!(Heard: WlDataDeviceManager);

impl Dispatch<WlKeyboard, ()> for Heard {
    fn event(
        state: &mut Self,
        _keyboard: &WlKeyboard,
        event: wl_keyboard::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_keyboard::Event::Enter { serial, .. } = event {
            state.entered = state.entered.max(Some(serial));
        }
    }
}

impl Dispatch<WlPointer, ()> for Heard {
    fn event(
        state: &mut Self,
        _pointer: &WlPointer,
        event: wl_pointer::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_pointer::Event::Enter { serial, .. } = event {
            state.entered = state.entered.max(Some(serial));
            state.pointed = true;
        }
    }
}

impl Dispatch<WlDataDevice, ()> for Heard {
    fn event(
        state: &mut Self,
        _device: &WlDataDevice,
        event: wl_data_device::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_data_device::Event::Selection { id } = event {
            state.selections.push(id);
        }
    }

    wayland_client::event_created_child!(Heard, WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (WlDataOffer, ()),
    ]);
}

impl Dispatch<WlDataOffer, ()> for Heard {
    fn event(
        state: &mut Self,
        offer: &WlDataOffer,
        event: wl_data_offer::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_data_offer::Event::Offer { mime_type } = event {
            state.types.push((offer.clone(), mime_type));
        }
    }
}

impl Dispatch<WlDataSource, ()> for Heard {
    fn event(
        state: &mut Self,
        _source: &WlDataSource,
        event: wl_data_source::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        // The program's copy written into the pipe it is asked into, whole
        // or until its reader lets go of it, as the holder does of a copy
        // past its bound.
        if let wl_data_source::Event::Send { fd, .. } = event {
            let written = File::from(fd).write_all(state.copy);
            assert!(
                written.is_ok() || state.copy.len() > KEPT_BYTES,
                "{written:?}"
            );
            state.sent += 1;
        }
    }
}

/// The holder on its thread: each turn taken until its connection ends,
/// and the bytes it holds told after each.
fn holding(socket: UnixStream) -> (Receiver<usize>, JoinHandle<()>) {
    let (told, held) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        let connection = Connection::from_socket(socket).expect("the holder's connection");
        let mut holder = Holder::new(connection).expect("the holder");
        while holder.turn(None).is_ok() {
            if told.send(holder.held_bytes()).is_err() {
                return;
            }
        }
    });
    (held, thread)
}

/// Waits until the holder says a turn `done` holds of, within
/// [`Timeout::Answer`]; at no turn does it hold more than `most`, one copy
/// -- were it to read its own stand-in back once it is the clipboard, it
/// would hold two.
fn turned(said: &Receiver<usize>, most: usize, done: impl Fn(usize) -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let now = said
            .recv_timeout(left)
            .expect("the holder took a turn within the bound");
        assert!(now <= most, "the holder holds {now} bytes");
        if done(now) {
            return;
        }
    }
}

/// Waits until the holder says it holds `bytes`, never more than `most`.
fn held(said: &Receiver<usize>, bytes: usize, most: usize) {
    turned(said, most, |now| now == bytes);
}

/// Waits until the holder's thread, which tells `said`, ended -- its
/// channel closed, within [`Timeout::Answer`] -- and joins it.
fn gone(said: &Receiver<usize>, thread: JoinHandle<()>) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match said.recv_timeout(left) {
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!(
                    "the holder did not end within {:?}",
                    Timeout::Answer.duration()
                )
            }
        }
    }
    thread.join().expect("the holder's thread ended");
}

/// What `reader` is written until its end, each wait for it within
/// [`Timeout::Answer`].
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn read_whole(reader: &mut std::io::PipeReader) -> Vec<u8> {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut read = Vec::new();
    loop {
        let mut asked = [PollFd::new(&*reader, PollFlags::IN)];
        let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
        let ready = poll(&mut asked, Some(&left)).expect("the paste waited on");
        assert_ne!(
            ready,
            0,
            "the paste not written within {:?}",
            Timeout::Answer.duration()
        );
        let mut chunk = [0u8; 4096];
        match reader.read(&mut chunk).expect("the paste read") {
            0 => return read,
            length => read.extend_from_slice(&chunk[..length]),
        }
    }
}

/// The program's side: its connection, queue and what it heard.
struct Program {
    queue: EventQueue<Heard>,
    heard: Heard,
    handle: QueueHandle<Heard>,
}

impl Program {
    /// A round trip: what it asked done, what it was told read.
    fn round(&mut self) {
        self.queue
            .roundtrip(&mut self.heard)
            .expect("the program's round trip");
    }

    /// What it is told read until `done` holds of it, within
    /// [`Timeout::Answer`].
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
    )]
    fn until(&mut self, done: impl Fn(&Heard) -> bool) {
        let deadline = Instant::now() + Timeout::Answer.duration();
        loop {
            self.queue
                .dispatch_pending(&mut self.heard)
                .expect("the program dispatched");
            if done(&self.heard) {
                return;
            }
            self.queue.flush().expect("the program's requests sent");
            let guard = self.queue.prepare_read().expect("nothing left to dispatch");
            let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
            let ready = {
                let connection = guard.connection_fd();
                let mut asked = [PollFd::new(&connection, PollFlags::IN)];
                poll(&mut asked, Some(&left)).expect("a wait")
            };
            assert_ne!(
                ready,
                0,
                "nothing told within {:?}",
                Timeout::Answer.duration()
            );
            guard.read().expect("the program read");
        }
    }
}

/// The compositor, the holder on its thread, and the program with the
/// keyboard, its seat's data device, and what it heard.
struct Copying {
    compositor: Compositor,
    said: Receiver<usize>,
    holder: JoinHandle<()>,
    program: Program,
    manager: WlDataDeviceManager,
    device: WlDataDevice,
    _surface: WlSurface,
    _keyboard: WlKeyboard,
    _pointer: WlPointer,
}

impl Copying {
    /// The program, with the keyboard, copying `text` once asked; the
    /// holder holding nothing.
    fn started(text: &'static [u8]) -> Self {
        let copying = Self::holding_by(text, holding);
        held(&copying.said, 0, 0);
        copying
    }

    /// The program, with the keyboard, copying `text` once asked; the
    /// holder started by `hold` on its socket.
    fn holding_by(
        text: &'static [u8],
        hold: impl FnOnce(UnixStream) -> (Receiver<usize>, JoinHandle<()>),
    ) -> Self {
        let (program_socket, program_served) = UnixStream::pair().expect("a socket pair");
        let (history_socket, history_served) = UnixStream::pair().expect("a socket pair");
        let mut compositor = Compositor::serving(program_served, history_served);
        let (said, holder) = hold(history_socket);
        // The program: a surface with the keyboard, a seat and its device.
        let connection = Connection::from_socket(program_socket).expect("the program's connection");
        let (globals, queue) = registry_queue_init::<Heard>(&connection).expect("the globals");
        let handle = queue.handle();
        let mut program = Program {
            queue,
            heard: Heard {
                copy: text,
                ..Heard::default()
            },
            handle: handle.clone(),
        };
        let compositor_global: WlCompositor = globals.bind(&handle, 4..=4, ()).expect("compositor");
        let seat: WlSeat = globals.bind(&handle, 1..=1, ()).expect("seat");
        let manager: WlDataDeviceManager = globals.bind(&handle, 3..=3, ()).expect("data devices");
        let surface = compositor_global.create_surface(&handle, ());
        let keyboard = seat.get_keyboard(&handle, ());
        let pointer = seat.get_pointer(&handle, ());
        let device = manager.get_data_device(&seat, &program.handle, ());
        program.round();
        compositor.ask(Command::Focus);
        // The keyboard's enter and the pointer's, the latest serial.
        program.until(|heard| heard.pointed);
        Self {
            compositor,
            said,
            holder,
            program,
            manager,
            device,
            _surface: surface,
            _keyboard: keyboard,
            _pointer: pointer,
        }
    }

    /// The program copies, for the key the enter's serial names; the
    /// holder reads the copy -- the program writes it as asked -- and
    /// keeps it: the program's source.
    fn copied(&mut self) -> WlDataSource {
        let source = self.copying_written();
        let copy = self.program.heard.copy.len();
        held(&self.said, copy, copy);
        self.program.round();
        source
    }

    /// The program copies, for the key the enter's serial names: its
    /// source, once the program wrote the copy into the holder's pipe and
    /// closed it.
    fn copying_written(&mut self) -> WlDataSource {
        let sent = self.program.heard.sent;
        let source = self.manager.create_data_source(&self.program.handle, ());
        source.offer(TEXT.to_owned());
        self.device.set_selection(
            Some(&source),
            self.program.heard.entered.unwrap_or_default(),
        );
        self.program.until(|heard| heard.sent == sent + 1);
        source
    }

    /// The program's `source` goes, as it does when the program closes:
    /// the clipboard it is told anew -- never none --, offering [`TEXT`]
    /// alone.
    fn gone(&mut self, source: &WlDataSource) -> WlDataOffer {
        let told = self.program.heard.selections.len();
        source.destroy();
        self.program.round();
        let anew = &self.program.heard.selections[told..];
        assert_eq!(anew.len(), 1, "{anew:?}");
        let offer = anew[0].clone().expect("the copy offered anew, never none");
        let types: Vec<&str> = self
            .program
            .heard
            .types
            .iter()
            .filter(|(of, _)| *of == offer)
            .map(|(_, mime_type)| mime_type.as_str())
            .collect();
        assert_eq!(types, [TEXT]);
        offer
    }

    /// A paste of `offer` asked: the pipe's reading end.
    fn pasting(&mut self, offer: &WlDataOffer) -> std::io::PipeReader {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        offer.receive(TEXT.to_owned(), writer.as_fd());
        drop(writer);
        self.program.round();
        reader
    }

    /// The compositor ended, and the holder with its connection.
    fn ended(self) {
        drop(self.compositor);
        gone(&self.said, self.holder);
    }
}

/// Requirement: D-20261224-1413-13 (copied text stays after its program is
/// closed, held in memory). Technique: scenario, end to end over the wire
/// with the compositor's selection core. Oracle: the decision -- what was
/// copied is pasted after its source went -- and the protocol: the
/// program is told the clipboard anew, never that it is empty.
#[test]
fn a_copy_is_pasted_from_the_holder_after_its_program_s_source_went() {
    let mut copying = Copying::started(COPIED);
    let source = copying.copied();
    let offer = copying.gone(&source);
    // Pasted: the holder writes what was copied.
    let mut reader = copying.pasting(&offer);
    assert_eq!(read_whole(&mut reader), COPIED);
    // A new copy ends the stand-in: the holder lets the old text go and
    // reads the new one. It never read its own stand-in back.
    while let Ok(now) = copying.said.try_recv() {
        assert!(now <= COPIED.len(), "the holder holds {now} bytes");
    }
    // The newer copy: the stand-in cancelled first, then the copy read.
    let _newer = copying.copying_written();
    held(&copying.said, 0, COPIED.len());
    held(&copying.said, COPIED.len(), COPIED.len());
    copying.ended();
}

/// Requirement: decision 0303, items 1 and 6 (a locked session reads
/// nothing; the history empties itself at the lock), as the brief's proof
/// "a locked session reads nothing" asks of the holder; review 1, finding 5
/// of block clipboardholder. Technique: state transition, end to end over
/// the wire. Oracle: the decision: from the lock on, the holder holds
/// nothing of the copy, and an offer of it taken before the lock reads
/// nothing.
///
/// The copy kept and its program gone, the holder's stand-in is the
/// clipboard; the lock empties it: the holder lets the text go, the
/// program is told the clipboard is none, and its paste of the offer it
/// took before reads nothing. After the lock, nothing comes back: the
/// holder keeps no copy until the person copies again.
#[test]
fn a_locked_session_reads_nothing_of_a_kept_copy() {
    let mut copying = Copying::started(COPIED);
    let source = copying.copied();
    let offer = copying.gone(&source);
    copying.compositor.ask(Command::Lock);
    held(&copying.said, 0, COPIED.len());
    copying
        .program
        .until(|heard| heard.selections.last().is_some_and(Option::is_none));
    let mut reader = copying.pasting(&offer);
    assert_eq!(read_whole(&mut reader), b"");
    // Nothing comes back after the lock: no copy until the next.
    let _newer = copying.copying_written();
    held(&copying.said, COPIED.len(), COPIED.len());
    copying.ended();
}

/// The longer copy: more than a pipe holds unread, so that a paste of it
/// waits for its reader.
static LONGER: [u8; 1 << 20] = [b'k'; 1 << 20];

/// Requirement: decision 0303, item 1, and its amendment of 2026-12-26 --
/// what the holder keeps lives only as long as its stand-in, a paste of it
/// being written included. Technique: state transition. Oracle: the
/// amendment: a paste under way when the stand-in is cancelled is written
/// no further.
#[test]
fn a_paste_under_way_ends_with_its_stand_in() {
    let mut copying = Copying::started(&LONGER);
    let source = copying.copied();
    let offer = copying.gone(&source);
    // The paste asked and left unread: the pipe fills, the rest waits.
    let mut reader = copying.pasting(&offer);
    // A new copy cancels the stand-in; its text let go.
    let newer = copying
        .manager
        .create_data_source(&copying.program.handle, ());
    newer.offer(TEXT.to_owned());
    copying.device.set_selection(
        Some(&newer),
        copying.program.heard.entered.unwrap_or_default(),
    );
    copying.program.round();
    held(&copying.said, 0, LONGER.len());
    // What was written before stays in the pipe; the rest never comes.
    let pasted = read_whole(&mut reader);
    assert!(pasted.len() < LONGER.len(), "{} bytes pasted", pasted.len());
    assert!(LONGER.starts_with(&pasted));
    copying.program.until(|heard| heard.sent == 2);
    copying.ended();
}

/// The longest copy: one byte past the bound.
static TOO_LONG: [u8; KEPT_BYTES + 1] = [b't'; KEPT_BYTES + 1];

/// Requirement: D-20261224-1413-13 keeps copied *text*, within the
/// holder's bound. Technique: equivalence partitioning -- an empty copy,
/// bytes that are no UTF-8, one byte past the bound. Oracle: the module's
/// contract: such a copy is let go unkept -- the holder holds nothing of
/// it at any turn, and holds the plain copy that follows. (An empty copy
/// and one past the bound are judged before the next is told; bytes that
/// are no UTF-8 may be replaced before their end is read, which keeps
/// nothing either. `keeping`'s unit tests judge each.)
#[test]
fn a_copy_of_no_text_or_past_the_bound_is_not_kept() {
    for copy in [&b""[..], &[0xff, 0xfe, 0x80][..], &TOO_LONG[..]] {
        let mut copying = Copying::started(copy);
        let _unkept = copying.copying_written();
        copying.program.heard.copy = COPIED;
        let _kept = copying.copying_written();
        turned(&copying.said, COPIED.len(), |now| {
            assert!(
                now == 0 || now == COPIED.len(),
                "{} bytes copied: the holder holds {now}",
                copy.len()
            );
            now == COPIED.len()
        });
        copying.ended();
    }
}

/// Requirement: the clipboard history's globals are its role's alone
/// (decision 0303, item 6). Technique: a public connection. Oracle: the
/// holder's error, naming the first global it is not shown.
#[test]
fn a_holder_not_granted_the_role_does_not_start() {
    let (program_socket, program_served) = UnixStream::pair().expect("a socket pair");
    let (_history_socket, history_served) = UnixStream::pair().expect("a socket pair");
    let compositor = Compositor::serving(program_served, history_served);
    let connection = Connection::from_socket(program_socket).expect("a public connection");
    let refused = Holder::new(connection).expect_err("refused");
    assert!(
        matches!(refused, Error::Ungranted("ext_data_control_manager_v1")),
        "{refused:?}"
    );
    drop(compositor);
}

/// Requirement: the program serves until it cannot go on, and then ends
/// with the reason, for its unit to start it again (§5d rule 27).
/// Technique: scenario -- the program's own `served`, on a granted
/// connection, its seat taken away. Oracle: the protocol (`finished`: the
/// device is of no seat any more) and `Refused`.
#[test]
fn the_program_serves_until_its_seat_goes() {
    let mut copying = Copying::holding_by(COPIED, |socket| {
        // The channel's end held by the thread, so that it closes as the
        // program ends.
        let (told, said) = mpsc::channel::<usize>();
        let serving = std::thread::spawn(move || {
            let _told = told;
            let Err(refused) = served(&[], move || Ok(socket), &mut Systemd::default());
            assert!(
                matches!(refused, Refused::Holder(Error::Finished)),
                "{refused:?}"
            );
        });
        (said, serving)
    });
    // Asked for the copy: the holder's device is made, of the seat.
    let _source = copying.copying_written();
    copying.compositor.ask(Command::SeatGone);
    gone(&copying.said, copying.holder);
    drop(copying.compositor);
}

/// Requirement: D-20261224-1434-20 item 1 and REQ-OBSERVE-392 -- the
/// holder, watched as every service of atomos's own that runs until it is
/// stopped, tells systemd it is alive while it works, rests once a whole
/// beat brought nothing to copy or paste, and is watched again as a copy
/// is asked. Technique: the program's own `served` on a granted
/// connection, systemd's notification socket bound by the test, a
/// watchdog of two milliseconds; its rest heard, then a copy asked, then
/// its seat taken away. Oracle: `sd_notify(3)`, a datagram `WATCHDOG=1`
/// on the socket, and systemd 257's `WATCHDOG_USEC=`
/// (`atomos_journal::notify::Watch`). Breaker: a turn that waits with no
/// bound tells nothing while nothing happens.
#[test]
fn the_holder_rests_while_nothing_is_copied_and_is_watched_again_by_a_copy() {
    let place = atomos_testkit::shallow::directory("clipboard").expect("a directory");
    let notify = place.path().join("notify");
    let heard = UnixDatagram::bind(&notify).expect("systemd's socket");
    let mut copying = Copying::holding_by(COPIED, |socket| {
        let (told, said) = mpsc::channel::<usize>();
        let serving = std::thread::spawn(move || {
            let _told = told;
            let mut systemd = Systemd {
                socket: Some(notify.display().to_string()),
                watchdog: Some(Duration::from_millis(2)),
            };
            let Err(refused) = served(&[], move || Ok(socket), &mut systemd);
            assert!(
                matches!(refused, Refused::Holder(Error::Finished)),
                "{refused:?}"
            );
        });
        (said, serving)
    });
    let mut said = [0_u8; 64];
    let mut next = || {
        assert!(
            atomos_testkit::peers::readable(&heard, Timeout::Answer),
            "nothing told"
        );
        let length = heard.recv(&mut said).expect("a word read");
        String::from_utf8_lossy(&said[..length]).into_owned()
    };
    // Alive while it starts, then at rest.
    loop {
        match next().as_str() {
            "WATCHDOG=1" => {}
            "WATCHDOG_USEC=0" => break,
            other => panic!("told {other} before its rest"),
        }
    }
    // Asked for the copy: the holder's device is made, of the seat, and
    // the holder is watched again.
    let _source = copying.copying_written();
    assert_eq!(next(), "WATCHDOG_USEC=2000");
    copying.compositor.ask(Command::SeatGone);
    gone(&copying.said, copying.holder);
    drop(copying.compositor);
}

/// Requirement: what pastes ask of the holder is bounded: at most
/// [`WRITES`] written at once, so that programs that ask and never read
/// hold no more of its descriptors (§12 bounds). Technique: boundary value
/// -- one paste past the bound, and a paste whose reader went while it
/// was written. Oracle: the bound: the paste past it is closed unwritten,
/// while each paste under way is still written whole; a reader gone
/// stops the holder for no other paste.
#[test]
fn a_paste_past_the_bound_is_refused_and_one_whose_reader_went_is_let_go() {
    let mut copying = Copying::started(&LONGER);
    let source = copying.copied();
    let offer = copying.gone(&source);
    // As many as are written at once, none read yet.
    let mut readers: Vec<std::io::PipeReader> =
        (0..WRITES).map(|_| copying.pasting(&offer)).collect();
    // One more: refused, its pipe closed unwritten.
    let mut refused = copying.pasting(&offer);
    assert_eq!(read_whole(&mut refused), b"");
    // Each paste under way written whole once read, and let go then.
    for reader in &mut readers {
        assert_eq!(read_whole(reader).len(), LONGER.len());
    }
    // A paste whose reader went while it is written: the one after it is
    // written whole all the same.
    drop(copying.pasting(&offer));
    let mut after = copying.pasting(&offer);
    assert_eq!(read_whole(&mut after).len(), LONGER.len());
    copying.ended();
}
