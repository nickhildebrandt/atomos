// SPDX-License-Identifier: Apache-2.0

//! The display a component of the shell is started on in a test, as its
//! unit starts it: a compositor of the server library alone
//! (`atomos-wayland`), listening under a name in a directory of the test's
//! own -- the component reaches it by `WAYLAND_DISPLAY`, its toolkit's
//! connection and its own private one alike -- and serving every
//! connection in one component's role, as the compositor serves a
//! connection whose unit its grant judged that component's
//! (`atomos_desktop_shell_v1` shown to it, [`ClientAccess::shell`]). One way for
//! every component: its role is the world's one argument.
//!
//! It offers what a component's surfaces need and no more: surfaces and
//! their buffers in shared memory, the one output, a seat with a pointer
//! and a keyboard, viewports, xdg-shell's windows and its popups with
//! their grabs, the shell's protocol, and the data device manager, which
//! GTK opens no display without (its `_gdk_wayland_display_open` asks for
//! the compositor, shared memory and it). A window of the top bar is
//! configured as wide as the output -- again, at its own height, where its
//! first buffer was of another width -- and the overview's as the output,
//! as the compositor sizes them; every window is placed at the output's
//! origin, and a popup where its positioner puts it against its parent.
//! Subsurfaces are offered with the surfaces (`wl_subcompositor`) and
//! placed nowhere. The keyboard's focus comes to a popup granted its grab
//! -- for the seat's last press, or for the serial the popup it is over
//! was granted its grab for -- and goes back to the popup's parent, a
//! window or a popup, as the popup ends; a window is given it no other
//! way. A grab is that focus alone: a press elsewhere dismisses no popup,
//! and the pointer goes where it is moved. A pointer standing still goes
//! to what is under it once the clients' requests are read: a surface
//! shown under it is entered, and one gone gives it to the surface
//! beneath, as the compositor picks again. It presents as a 60 Hz
//! screen does: a frame callback is answered at its next refresh, never
//! sooner, by a timer of its loop. It draws nothing: a buffer is let go as
//! its commit is applied.
//!
//! What it leaves out is the compositor's own judgement of its clients:
//! no liveness ping ends a component and no budget of processor time
//! limits a dispatch -- the compositor's tests hold those, through its
//! program -- so that a component under memcheck, many times slower, is
//! served however long it takes. Nor does it present frames
//! (`wp_presentation` is not offered).
//!
//! The world runs in a thread of its own, on `atomos-event-loop`, so that
//! it serves the component however long the test is held. The test hands
//! it a person's hand -- the pointer moved, a button or a key pressed or
//! let go ([`Input`]) -- and asks to be told once what it shows holds a
//! state ([`World::until`]), both over a channel the loop wakes for; what
//! it shows ([`Shown`]) is judged after every turn.

use std::cell::OnceCell;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_display_scale::Scale;
use atomos_event_loop::{
    EventLoop, Generic, LoopHandle, PostAction, Readiness, Received, Refused, RegistrationToken,
    Sender, TimeoutAction, Timer,
};
use atomos_testkit::timeout::Timeout;
use atomos_wayland::access::ClientAccess;
use atomos_wayland::compositor::{
    self, Attached, BufferAssignment, CompositorHandler, CompositorState,
};
use atomos_wayland::data_device::{DataDeviceHandler, DataDeviceState};
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size, Transform};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::retained::{Retained, RetainedHandler};
use atomos_wayland::seat::{CursorImage, KeymapFile, Repeat, ResolvedKey, SeatHandler, SeatState};
use atomos_wayland::selection::SelectionHandler;
use atomos_wayland::serial::{Serial, SerialCounter};
use atomos_wayland::shell::{Area, PIECE_BYTES, ShellHandler, ShellState};
use atomos_wayland::shm::ShmState;
use atomos_wayland::socket::{Accepted, ListeningSocketSource};
use atomos_wayland::viewporter::ViewporterState;
use atomos_wayland::xdg::{
    PopupConfigure, PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::{Handling, Modifier};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_callback::WlCallback;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{Client, ClientId, Display, DisplayHandle, ObjectId, Resource as _};

/// A key that means nothing to the compositor: no keysym, no modifier, no
/// text, left to the client -- the world resolves no key, its components
/// read keys by their own keymap, as the own server's tests send them.
const UNRESOLVED: ResolvedKey = ResolvedKey {
    keysym: 0,
    latin_keysym: 0,
    modifiers: Modifier::empty(),
    consumed: Modifier::empty(),
    handling: Handling::Client,
    text: String::new(),
    composing: None,
};

/// The width of the world's one output, in logical pixels: a laptop's
/// screen.
pub const WIDTH: i32 = 1280;

/// The height of the world's one output.
pub const HEIGHT: i32 = 800;

/// The name the world listens under in its directory.
const NAME: &str = "wayland-0";

/// The world's refresh: one frame every 1/60 s, as a 60 Hz screen
/// presents them, counted from the world's start. A frame callback is
/// answered at the next refresh, never sooner, however fast it is asked
/// for: a component draws on the world as on a screen.
const FRAME: Duration = Duration::from_micros(16_667);

/// How long from `elapsed` since the world started to its next refresh: a
/// whole frame where `elapsed` is a refresh itself.
fn until_next_refresh(elapsed: Duration) -> Duration {
    let frame = FRAME.as_nanos();
    let into = elapsed.as_nanos() % frame;
    Duration::from_nanos(u64::try_from(frame - into).unwrap_or(u64::MAX))
}

/// The keymap of the world's seat: the evdev keycodes and a US layout,
/// compiled by each client from the system's XKB data, as a keymap the
/// compositor compiles from the machine's layout is.
const KEYMAP: &str = "xkb_keymap {\n\
    \txkb_keycodes { include \"evdev+aliases(qwerty)\" };\n\
    \txkb_types { include \"complete\" };\n\
    \txkb_compat { include \"complete\" };\n\
    \txkb_symbols { include \"pc+us+inet(evdev)\" };\n\
    };\n";

/// How many asks the world's channel holds before a send is refused: more
/// than a test sends at once.
const ASKS: NonZeroUsize = match NonZeroUsize::new(16) {
    Some(bound) => bound,
    None => NonZeroUsize::MIN,
};

/// What went wrong making the world.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Its directory could not be made.
    #[error("the world's directory could not be made")]
    Directory(#[source] std::io::Error),
    /// It failed before it listened: what it said.
    #[error("the world ended before it listened: {0}")]
    Ended(String),
    /// It was not listening within its bound.
    #[error("the world was not listening within {:?}", .0.duration())]
    Late(Timeout),
}

/// A person's hand on the world's seat.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Input {
    /// The pointer moved to `x`, `y` on the output, in logical pixels.
    Position {
        /// From the output's left edge.
        x: f64,
        /// From its top edge.
        y: f64,
    },
    /// A button, as the kernel numbers it (`BTN_LEFT` is 0x110), pressed
    /// or let go.
    Button {
        /// Its code.
        button: u32,
        /// Pressed, or let go.
        pressed: bool,
    },
    /// A key, as the kernel numbers it (`KEY_ESC` is 1), pressed or let go.
    Key {
        /// Its code.
        code: u32,
        /// Pressed, or let go.
        pressed: bool,
    },
}

/// What the world shows, as a test judges it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Shown {
    /// Each window, oldest first.
    pub windows: Vec<ShownWindow>,
    /// Each popup -- a menu, a popover -- oldest first.
    pub menus: Vec<ShownMenu>,
}

/// A window the world shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShownWindow {
    /// Whether it shows a buffer.
    pub mapped: bool,
    /// Its window geometry's size, where its client set one.
    pub size: Option<(i32, i32)>,
}

/// A popup the world shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShownMenu {
    /// Whether it shows a buffer.
    pub mapped: bool,
    /// Whether it holds the seat's grab: the keyboard's focus is its.
    pub grabbing: bool,
    /// Its place on the output and its size.
    pub area: (i32, i32, i32, i32),
}

/// A state of what the world shows the test waits for.
type Held = Box<dyn Fn(&Shown) -> bool + Send>;

/// A state waited for and the sender told once it holds.
type Wait = (Held, mpsc::Sender<()>);

/// What the test asks of the world.
enum Asked {
    /// A person's hand, each handed to the seat as it is taken.
    Input(Vec<Input>),
    /// To be told on the sender once the state holds.
    Until(Held, mpsc::Sender<()>),
    /// To be told what the world shows.
    Shown(mpsc::Sender<Shown>),
}

/// A state the world was not seen in within its bound.
#[derive(Debug, thiserror::Error)]
#[error(
    "{what} was not seen within {:?}; the world showed {shown}; it said: {said}",
    .bound.duration()
)]
pub struct Missed {
    /// What was waited for.
    what: String,
    /// How long.
    bound: Timeout,
    /// What the world showed then.
    shown: String,
    /// What the world said until then.
    said: String,
}

/// The world: a compositor of the server library serving one component's
/// role on a named socket in a directory of the test's own, in a thread of
/// its own. Dropped, it ends: the sender of asks goes first, which ends
/// its loop at its next wake, then its thread is waited for and every
/// connection it served is closed with it.
pub struct World {
    /// What the test asks of the world.
    asks: Sender<Asked>,
    /// The world's thread, waited for once the asks are gone.
    _thread: Joined,
    /// What the world said, each line as it was said.
    said: Arc<Mutex<Vec<String>>>,
    /// The socket's path: what `WAYLAND_DISPLAY` names.
    socket: PathBuf,
    /// The directory the socket is in, taken away after the world.
    _directory: atomos_testkit::shallow::Directory,
}

/// The world's thread, waited for as it is dropped. A panic of the thread
/// was printed by the panic hook as it happened, and every later ask of
/// the test fails for the world gone.
struct Joined(Option<JoinHandle<()>>);

impl Drop for Joined {
    fn drop(&mut self) {
        let _ended = self.0.take().map(JoinHandle::join);
    }
}

impl std::fmt::Debug for World {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("World")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl World {
    /// A world of [`WIDTH`] by [`HEIGHT`] that serves every connection to
    /// its socket as the component of `role`, once it listens.
    ///
    /// # Errors
    ///
    /// [`Error`] where its directory could not be made, or it failed or was
    /// late to listen.
    pub fn listening(role: ShellRole) -> Result<Self, Error> {
        // The kit's directory (§5d rule 31), whose path is short wherever it
        // lies: a client connects to the socket by its path, which is cut at
        // 108 bytes.
        let directory = atomos_testkit::shallow::directory("world").map_err(Error::Directory)?;
        let said = Arc::new(Mutex::new(Vec::new()));
        let (ready, listening) = mpsc::channel();
        let thread = std::thread::spawn({
            let directory = directory.path().to_owned();
            let said = Arc::clone(&said);
            move || ended(served(&directory, role, &ready, &said), &ready, &said)
        });
        let asks = listened(listening.recv_timeout(Timeout::Start.duration()))?;
        Ok(Self {
            asks,
            _thread: Joined(Some(thread)),
            said,
            socket: directory.path().join(NAME),
            _directory: directory,
        })
    }

    /// The socket's path, which a component is given in `WAYLAND_DISPLAY`.
    #[must_use]
    pub fn display(&self) -> &Path {
        &self.socket
    }

    /// Hands `inputs` to the seat, in order.
    ///
    /// # Panics
    ///
    /// Where the world took no ask: it ended, or its channel is full.
    pub fn input(&self, inputs: impl IntoIterator<Item = Input>) {
        self.ask(Asked::Input(inputs.into_iter().collect()));
    }

    /// Returns once `held` holds of what the world shows, judged after each
    /// of its turns, within `bound`.
    ///
    /// # Errors
    ///
    /// [`Missed`], with what the world showed and said, where it was not
    /// seen to hold.
    ///
    /// # Panics
    ///
    /// Where the world took no ask: it ended, or its channel is full.
    pub fn until(
        &self,
        what: &str,
        bound: Timeout,
        held: impl Fn(&Shown) -> bool + Send + 'static,
    ) -> Result<(), Missed> {
        let (told, heard) = mpsc::channel();
        self.ask(Asked::Until(Box::new(held), told));
        let missed = heard.recv_timeout(bound.duration()).err();
        missed.map_or(Ok(()), |_| Err(self.missed(what, bound)))
    }

    /// `what`, not seen within `bound`: with what the world shows and said.
    fn missed(&self, what: &str, bound: Timeout) -> Missed {
        let shown = self.shown();
        Missed {
            what: what.to_owned(),
            bound,
            shown: format!("{shown:?}"),
            said: self.said(),
        }
    }

    /// What the world shows now, where it answered within
    /// [`Timeout::Answer`].
    ///
    /// # Panics
    ///
    /// Where the world took no ask: it ended, or its channel is full.
    #[must_use]
    pub fn shown(&self) -> Option<Shown> {
        let (told, heard) = mpsc::channel();
        self.ask(Asked::Shown(told));
        heard.recv_timeout(Timeout::Answer.duration()).ok()
    }

    /// What the world said so far, a line each: a client connected, or a
    /// connection refused or accepted again, as its socket says it; a
    /// client that could not be served or written to; a popup's grab
    /// refused; the pointer's image set; a drag started, ended or refused;
    /// the shell's global bound or let go, and what a component asked of
    /// it by the shell's protocol; and, last, the world ended with what
    /// failed.
    #[must_use]
    pub fn said(&self) -> String {
        self.said
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .join("\n")
    }

    /// `asked` sent to the world's thread.
    fn ask(&self, asked: Asked) {
        let refused = self.asks.send(asked).err().map(|refused| why(&refused));
        assert!(
            refused.is_none(),
            "the world took no ask: {refused:?}; it said: {}",
            self.said()
        );
    }
}

/// Why the world took no ask.
const fn why(refused: &Refused<Asked>) -> &'static str {
    match refused {
        Refused::Full(_) => "its channel holds as many asks as its bound",
        Refused::Closed(_) => "it ended",
    }
}

/// The world's sender of asks, from what its thread said within its bound;
/// what the thread said where it failed, and that it was late or ended
/// without a word else.
fn listened(
    heard: Result<Result<Sender<Asked>, String>, mpsc::RecvTimeoutError>,
) -> Result<Sender<Asked>, Error> {
    match heard {
        Ok(listening) => listening.map_err(Error::Ended),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(Error::Late(Timeout::Start)),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(Error::Ended(String::from("without a word")))
        }
    }
}

/// How the world's thread ended, `result`, told: where it failed, said as
/// the world's last line -- a test reads it there once the world listened
/// -- and sent on `ready`, to a test still waiting for the world to
/// listen.
fn ended(
    result: Result<(), Failed>,
    ready: &mpsc::Sender<Result<Sender<Asked>, String>>,
    said: &Mutex<Vec<String>>,
) {
    if let Err(failed) = result {
        let why = atomos_error::said(&failed);
        said.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("the world ended: {why}"));
        // A test that no longer waits for the world to listen is all a
        // refused send says.
        let _told: Result<(), _> = ready.send(Err(why));
    }
}

/// `result` said as a line, where it failed: `what`, and why.
fn failure<T, E: std::error::Error + 'static>(result: Result<T, E>, what: &str) -> Option<String> {
    result
        .err()
        .map(|error| format!("{what}: {}", atomos_error::said(&error)))
}

/// The compositor's state: what it serves, and what it shows.
struct Compositor {
    shell: ShellState,
    _surfaces: CompositorState,
    _shm: ShmState,
    _viewporter: ViewporterState,
    _data_device: DataDeviceState,
    xdg: XdgShellState,
    seat: SeatState,
    _output: Output,
    serials: Arc<SerialCounter>,
    retained: Retained,
    /// The role every client is served in.
    role: ShellRole,
    /// Each window, oldest first.
    windows: Vec<ToplevelSurface>,
    /// Each popup, oldest first.
    menus: Vec<PopupSurface>,
    /// The frame callbacks waiting for the next frame.
    callbacks: Vec<WlCallback>,
    /// When the world started, which its clock counts from.
    started: Instant,
    /// The serial of the seat's last press, which a popup's grab names.
    pressed: Option<Serial>,
    /// Each popup holding a grab, by its surface, and the serial it was
    /// granted for: a popup over it is granted its own for that serial.
    grabs: Vec<(ObjectId, Serial)>,
    /// What the world said since a turn last took it.
    said: Vec<String>,
    /// The top bar's windows sized across the output already, by their
    /// surfaces ([`Compositor::across`]).
    across: Vec<ObjectId>,
    /// The surface under the pointer, where one is, and where on it the
    /// pointer was given, in its own coordinates.
    pointer: Option<(WlSurface, f64, f64)>,
    /// Where the pointer is on the output, once it was moved.
    position: Option<(f64, f64)>,
}

/// What the loop's callbacks are handed: the display and the compositor.
struct Served {
    display: Display<Compositor>,
    compositor: Compositor,
    /// The loop, of which each client's socket is a source from its
    /// connection to its end, as the compositor's are: its wait names the
    /// clients ready.
    handle: LoopHandle<Served>,
    /// Each client's source, by the client: taken out of the loop once the
    /// display let the client go.
    sources: Vec<(ClientId, RegistrationToken)>,
    /// The world's states waited for.
    waits: Vec<Wait>,
    /// Whether the test is gone.
    ended: bool,
}

/// The compositor's state, its globals made on `handle`, serving every
/// client as `role`.
fn compositor(handle: &DisplayHandle, role: ShellRole) -> Result<Compositor, Failed> {
    let serials = Arc::new(SerialCounter::new());
    let output = Output::new(
        Identity {
            name: const { WireString::literal("WORLD-1") },
            description: const { WireString::literal("the test world's screen") },
            make: const { WireString::literal("atomos") },
            model: const { WireString::literal("world") },
            size_millimetres: Size::new(300, 190),
        },
        State {
            mode: Mode {
                size: Size::new(WIDTH, HEIGHT),
                refresh: 60_000,
            },
            transform: Transform::Normal,
            scale: Scale::ONE,
            location: Point::new(0, 0),
        },
    );
    let _output = output.create_global::<Compositor>(handle);
    let mut shell = ShellState::new::<Compositor>(handle);
    // One workspace, the first shown, as a session begins.
    shell.workspaces(1, 0);
    Ok(Compositor {
        shell,
        _surfaces: CompositorState::new::<Compositor>(handle),
        _shm: ShmState::new::<Compositor>(handle),
        _viewporter: ViewporterState::new::<Compositor>(handle),
        _data_device: DataDeviceState::new::<Compositor>(handle),
        xdg: XdgShellState::new::<Compositor>(handle, Arc::clone(&serials)),
        seat: SeatState::new::<Compositor>(
            handle,
            const { WireString::literal("seat0") },
            KeymapFile::new(KEYMAP).map_err(failed("its seat's keymap"))?,
            Repeat {
                rate: 33,
                delay: 500,
            },
            Arc::clone(&serials),
        ),
        _output: output,
        serials,
        retained: Retained::new(),
        role,
        windows: Vec::new(),
        menus: Vec::new(),
        callbacks: Vec::new(),
        started: Instant::now(),
        across: Vec::new(),
        pressed: None,
        grabs: Vec::new(),
        said: Vec::new(),
        pointer: None,
        position: None,
    })
}

/// The world's thread: the compositor made, listening on [`NAME`] in
/// `directory` with every connection served as `role`, its sender of asks
/// handed on `ready`; then turned until the sender of asks is gone, what
/// it says kept in `said`.
fn served(
    directory: &Path,
    role: ShellRole,
    ready: &mpsc::Sender<Result<Sender<Asked>, String>>,
    said: &Arc<Mutex<Vec<String>>>,
) -> Result<(), Failed> {
    let display = Display::<Compositor>::new(atomos_wayland::quota::IDS);
    let compositor = compositor(&display.handle(), role)?;
    let mut event_loop = EventLoop::<Served>::new().map_err(failed("its loop"))?;
    let handle = event_loop.handle();
    let socket = ListeningSocketSource::bind(directory, NAME).map_err(failed("its socket"))?;
    let accepting = {
        let said = Arc::clone(said);
        move |accepted, served: &mut Served| {
            let line = served.accepted(accepted);
            said.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line);
        }
    };
    handle
        .insert_source(socket, accepting)
        .map_err(failed("its socket's source"))?;
    let (asks, asked) = atomos_event_loop::channel(ASKS).map_err(failed("its asks"))?;
    handle
        .insert_source(asked, Served::asked)
        .map_err(failed("its asks' source"))?;
    // The screen's refresh, from the world's start on.
    let refresh = Timer::from_duration(until_next_refresh(compositor.started.elapsed()));
    handle
        .insert_source(refresh, Served::refreshed)
        .map_err(failed("its refresh"))?;
    let mut served = Served {
        display,
        compositor,
        handle,
        sources: Vec::new(),
        waits: Vec::new(),
        ended: false,
    };
    // A test gone before it heard drops its end of the asks: the loop is
    // told so at its first wake, and ends.
    let _sent: Result<(), _> = ready.send(Ok(asks));
    while !served.ended {
        event_loop
            .dispatch(None, &mut served)
            .map_err(failed("its loop"))?;
        turned(&mut served, said);
    }
    Ok(())
}

/// `part` of the world failed, for an error: what its thread ends with.
fn failed<E: std::error::Error + 'static>(part: &'static str) -> impl FnOnce(E) -> Failed {
    move |error: E| Failed::Part {
        part,
        cause: Box::new(error),
    }
}

/// What the world's thread failed at, said as the world's last line
/// ([`ended`]).
#[derive(Debug, thiserror::Error)]
enum Failed {
    /// A part of it could not be made or could not turn: its display, its
    /// loop, its socket, a source of its loop, its seat's keymap.
    #[error("{part}")]
    Part {
        /// The part.
        part: &'static str,
        /// Why.
        #[source]
        cause: Box<dyn std::error::Error>,
    },
}

/// The client the display served a socket as, `inserted`; or, where the
/// display refused it, the socket's source `token` taken out of the loop
/// of `handle`, and the socket closed with it.
///
/// # Errors
///
/// The display's refusal.
fn served_as(
    handle: &LoopHandle<Served>,
    token: RegistrationToken,
    inserted: Result<Client, std::io::Error>,
) -> Result<Client, std::io::Error> {
    match inserted {
        Ok(client) => Ok(client),
        Err(error) => {
            let _gone = handle.remove(token);
            Err(error)
        }
    }
}

/// The requests of the client `id` dispatched, as its socket's source
/// says there are some, or that it hung up.
fn dispatched(served: &mut Served, id: &ClientId) {
    let _read = served
        .display
        .dispatch_clients(&mut served.compositor, std::slice::from_ref(id));
}

impl Served {
    /// What the socket handed the world, served -- a client in the world's
    /// role -- and said.
    fn accepted(&mut self, accepted: Accepted) -> String {
        match accepted {
            Accepted::Client { stream, caller } => {
                let access = ClientAccess::shell(self.compositor.role);
                let access = Arc::new(access.with_caller(caller.ok()));
                let served = self.serve(stream, access);
                failure(served, "a client could not be served")
                    .unwrap_or_else(|| String::from("a client connected"))
            }
            Accepted::Resumed((_, _, line)) | Accepted::Shut((_, _, line)) => line,
            Accepted::Refused { said, .. } => said.map_or_else(
                || String::from("a connection was refused"),
                |(_, _, line)| line,
            ),
        }
    }

    /// `stream` served as a client of `access`, its socket a source of the
    /// loop from now on: watched first, so that a socket the loop refuses
    /// is never served -- closed at once, its peer told so --, and served
    /// then, its watch taken out where the display refuses it.
    fn serve(
        &mut self,
        stream: UnixStream,
        access: Arc<ClientAccess>,
    ) -> Result<(), std::io::Error> {
        let socket = Arc::new(stream);
        // The client's id, set once the display served it: the loop
        // dispatches nothing before, so none is told without it.
        let id: Rc<OnceCell<ClientId>> = Rc::new(OnceCell::new());
        let told = Rc::clone(&id);
        let token = self
            .handle
            .insert_source(
                Generic::<_, std::io::Error>::new(Arc::clone(&socket)),
                move |_: Readiness, served: &mut Served| {
                    told.get().into_iter().for_each(|id| dispatched(served, id));
                    Ok(PostAction::Continue)
                },
            )
            .map_err(std::io::Error::other)?;
        let inserted = self.display.handle().insert_client(socket, access);
        let client = served_as(&self.handle, token, inserted)?;
        let _first = id.set(client.id());
        self.sources.push((client.id(), token));
        Ok(())
    }

    /// What the test asked, done.
    fn asked(received: Received<Asked>, served: &mut Self) {
        match received {
            Received::Value(Asked::Input(inputs)) => inputs
                .into_iter()
                .for_each(|input| served.compositor.input(input)),
            Received::Value(Asked::Until(held, told)) => served.waits.push((held, told)),
            // A test that no longer waits is all a refused send says.
            Received::Value(Asked::Shown(told)) => drop(told.send(served.compositor.shown())),
            Received::Closed => served.ended = true,
        }
    }
}

/// What a turn of the loop leaves to do: the pointer given to what is
/// under it now, the shell's state told, what the world said to its
/// clients flushed, and each state waited for that holds told.
fn turned(served: &mut Served, said: &Mutex<Vec<String>>) {
    served.forget_gone();
    served.compositor.repick();
    served.compositor.shell.tell(|_| PIECE_BYTES);
    // Said before it is flushed: a client that hears the world's answer
    // reads what the world said of what it asked.
    let mut lines = said.lock().unwrap_or_else(PoisonError::into_inner);
    lines.append(&mut served.compositor.said);
    let flushed = served.display.flush_clients();
    lines.extend(failure(flushed, "a client could not be written to"));
    drop(lines);
    let shown = served.compositor.shown();
    served.waits.retain(|(held, told)| {
        let holds = held(&shown);
        // A test that no longer waits is all a refused send says.
        let _told: Option<Result<(), _>> = holds.then(|| told.send(()));
        !holds
    });
}

impl Served {
    /// The sources of the clients the display let go taken out of the
    /// loop, their sockets closed with them.
    fn forget_gone(&mut self) {
        let backend = self.display.handle().backend_handle();
        let handle = &self.handle;
        self.sources.retain(|(id, token)| {
            let served = backend.get_client_data(id).is_ok();
            if !served {
                let _gone = handle.remove(*token);
            }
            served
        });
    }

    /// A refresh: every frame callback waiting answered, and the next
    /// refresh due ([`FRAME`]).
    fn refreshed(_: Instant, served: &mut Self) -> TimeoutAction {
        served.compositor.frame();
        TimeoutAction::ToDuration(until_next_refresh(served.compositor.started.elapsed()))
    }
}

impl Compositor {
    /// The world's clock, in milliseconds since it started: what a frame
    /// callback and an input are stamped with.
    fn milliseconds(&self) -> u32 {
        u32::try_from(self.started.elapsed().as_millis()).unwrap_or(u32::MAX)
    }

    /// A frame: every callback waiting answered.
    fn frame(&mut self) {
        let time = self.milliseconds();
        for callback in std::mem::take(&mut self.callbacks) {
            callback.done(time);
        }
    }

    /// `input` handed to the seat.
    fn input(&mut self, input: Input) {
        let time = self.milliseconds();
        match input {
            Input::Position { x, y } => self.point(x, y, time),
            Input::Button { button, pressed } => {
                let serial = self.seat.pointer_button(time, button, pressed);
                if pressed {
                    self.pressed = serial;
                }
            }
            Input::Key { code, pressed } => {
                let _serial = self.seat.key(time, code, pressed, &UNRESOLVED);
            }
        }
    }

    /// The pointer moved to `x`, `y` on the output at `time`: moved on the
    /// surface it is over, or entering the one it is over now, or leaving
    /// every surface.
    fn point(&mut self, x: f64, y: f64, time: u32) {
        let under = self.under(x, y);
        let over = under.as_ref().map(|(surface, _, _)| surface);
        let focus = self.pointer.as_ref().map(|(surface, _, _)| surface);
        match &under {
            Some((_, local_x, local_y)) if over == focus => {
                self.seat.pointer_motion(time, *local_x, *local_y);
            }
            _ => self.seat.set_pointer_focus(
                under
                    .as_ref()
                    .map(|(surface, local_x, local_y)| (surface, *local_x, *local_y)),
                time,
            ),
        }
        self.pointer = under;
        self.position = Some((x, y));
    }

    /// The pointer, standing still, given to what is under it now, where
    /// that changed: a surface shown, moved or gone under it is entered,
    /// moved on or left as by a motion, as the compositor picks again
    /// once its clients' requests are read (`Desktop::repick_if_stale`).
    /// No order holds a client's commit before the test's hand, which
    /// comes over a channel of its own: a pointer put where a popup is
    /// about to be shown goes to the popup once it is.
    fn repick(&mut self) {
        if let Some((x, y)) = self.position
            && self.under(x, y) != self.pointer
        {
            let time = self.milliseconds();
            self.point(x, y, time);
        }
    }

    /// The surface under `x`, `y` on the output and the place there in its
    /// own coordinates: a popup before a window, the newest first.
    fn under(&self, x: f64, y: f64) -> Option<(WlSurface, f64, f64)> {
        let menus = self
            .menus
            .iter()
            .rev()
            .filter(|menu| menu.is_mapped())
            .filter_map(|menu| Some((menu.wl_surface(), self.menu_area(menu)?)));
        let windows = self
            .windows
            .iter()
            .rev()
            .filter(|window| window.is_mapped())
            .map(|window| (window.wl_surface(), window_area(window.wl_surface())));
        menus.chain(windows).find_map(|(surface, area)| {
            let local_x = x - f64::from(area.location.x);
            let local_y = y - f64::from(area.location.y);
            let inside = (0.0..f64::from(area.size.width)).contains(&local_x)
                && (0.0..f64::from(area.size.height)).contains(&local_y);
            // A surface's own coordinates count from its buffer's corner,
            // its window geometry's place within it.
            let geometry = geometry_of(surface).map_or_else(Point::default, |area| area.location);
            inside.then(|| {
                (
                    surface.clone(),
                    local_x + f64::from(geometry.x),
                    local_y + f64::from(geometry.y),
                )
            })
        })
    }

    /// Where `menu` is on the output: its parent's place, and where its
    /// positioner put it against its parent's window geometry.
    fn menu_area(&self, menu: &PopupSurface) -> Option<Rectangle<Logical>> {
        let placed = menu.acknowledged()?.geometry;
        let parent = menu.parent()?;
        let parent_location = self
            .menus
            .iter()
            .find(|other| *other.wl_surface() == parent)
            .and_then(|other| self.menu_area(other))
            .map_or_else(|| window_area(&parent).location, |area| area.location);
        Some(Rectangle {
            location: Point::new(
                parent_location.x.saturating_add(placed.location.x),
                parent_location.y.saturating_add(placed.location.y),
            ),
            size: placed.size,
        })
    }

    /// What the world shows now.
    fn shown(&self) -> Shown {
        let focus = self.seat.keyboard_focus();
        Shown {
            windows: self
                .windows
                .iter()
                .map(|window| ShownWindow {
                    mapped: window.is_mapped(),
                    size: geometry_of(window.wl_surface())
                        .map(|area| (area.size.width, area.size.height)),
                })
                .collect(),
            menus: self
                .menus
                .iter()
                .map(|menu| ShownMenu {
                    mapped: menu.is_mapped(),
                    grabbing: focus.as_ref() == Some(menu.wl_surface()),
                    area: self.menu_area(menu).map_or((0, 0, 0, 0), |area| {
                        (
                            area.location.x,
                            area.location.y,
                            area.size.width,
                            area.size.height,
                        )
                    }),
                })
                .collect(),
        }
    }

    /// The top bar's window, showing a buffer narrower or wider than the
    /// output, configured once as wide as it at its own height: its first
    /// frame is drawn before it took the size of its first configure, as
    /// the compositor sizes it when it is first shown
    /// (`Desktop::panel_across`).
    fn across(&mut self, surface: &WlSurface) {
        let first = self.role == ShellRole::Panel && !self.across.contains(&surface.id());
        if first
            && let Some(window) = self
                .windows
                .iter()
                .find(|window| window.wl_surface() == surface)
        {
            self.across.push(surface.id());
            let size = window_area(surface).size;
            if size.width != WIDTH {
                window.with_pending(|pending| pending.size = Some(Size::new(WIDTH, size.height)));
                let _serial = window.send_configure();
            }
        }
    }

    /// The size the compositor gives a window of the world's role: the top
    /// bar as wide as the output, its height its own; the overview the
    /// output; any other its own.
    const fn window_size(&self) -> Option<Size<Logical>> {
        match self.role {
            ShellRole::Panel => Some(Size::new(WIDTH, 0)),
            ShellRole::Overview => Some(Size::new(WIDTH, HEIGHT)),
            _ => None,
        }
    }
}

/// A surface's window geometry, where its client set one.
fn geometry_of(surface: &WlSurface) -> Option<Rectangle<Logical>> {
    compositor::with_state(surface, |state| state.window_geometry).flatten()
}

/// Where a window is on the output: at its origin, as large as its window
/// geometry, or as the output where it set none.
fn window_area(surface: &WlSurface) -> Rectangle<Logical> {
    Rectangle {
        location: Point::new(0, 0),
        size: geometry_of(surface).map_or(Size::new(WIDTH, HEIGHT), |area| area.size),
    }
}

impl CompositorHandler for Compositor {
    fn commit(&mut self, surface: &WlSurface) {
        // A buffer applied is let go at once, with its commit's release
        // callbacks: the world draws nothing. Its frame callbacks wait for
        // the next frame.
        let taken = compositor::with_state(surface, |state| {
            self.callbacks
                .extend(std::mem::take(&mut state.frame_callbacks));
            (
                state.buffer.take(),
                std::mem::take(&mut state.release_callbacks),
            )
        });
        let drew = matches!(taken, Some((Some(BufferAssignment::New(_)), _)));
        if let Some((Some(BufferAssignment::New(held)), releases)) = taken {
            Attached::new(held, releases).release();
        }
        if drew {
            self.across(surface);
        }
        // A window or popup's first commit asks for its first configure.
        if let Some(window) = self
            .windows
            .iter()
            .find(|window| window.wl_surface() == surface && !window.is_configure_sent())
        {
            let size = self.window_size();
            window.with_pending(|pending| {
                pending.size = size.or(pending.size);
                pending.bounds = Some(Size::new(WIDTH, HEIGHT));
            });
            let _serial = window.send_configure();
        }
        if let Some(menu) = self
            .menus
            .iter()
            .find(|menu| menu.wl_surface() == surface && !menu.is_configure_sent())
        {
            let positioner = menu.positioner();
            let placed = |pending: &mut PopupConfigure| {
                pending.geometry = positioner.map_or(pending.geometry, |at| at.geometry());
            };
            menu.with_pending(placed);
            let _serial = menu.send_configure();
        }
    }
}

impl XdgShellHandler for Compositor {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.xdg
    }

    fn new_toplevel(&mut self, toplevel: ToplevelSurface) {
        self.windows.retain(ToplevelSurface::is_alive);
        self.windows.push(toplevel);
    }

    fn new_popup(&mut self, popup: PopupSurface) {
        self.menus.retain(PopupSurface::is_alive);
        self.menus.push(popup);
    }

    fn toplevel_destroyed(&mut self, toplevel: ToplevelSurface) {
        self.windows
            .retain(|window| window.wl_surface() != toplevel.wl_surface());
    }

    fn popup_destroyed(&mut self, popup: PopupSurface) {
        self.menus
            .retain(|menu| menu.wl_surface() != popup.wl_surface());
        let id = popup.wl_surface().id();
        self.grabs.retain(|(grabbing, _)| *grabbing != id);
        // The grab ends with its popup: the keyboard goes back to the
        // popup it was over, or its window.
        if self.seat.keyboard_focus().as_ref() == Some(popup.wl_surface()) {
            let parent = popup.parent();
            self.seat.set_keyboard_focus(parent.as_ref());
        }
    }

    /// Granted for the seat's last press, however many releases and
    /// motions came since, or, over the popup holding the topmost grab --
    /// the keyboard's focus --, for the serial that grab was granted for:
    /// as the compositor grants one (`Desktop::grant_grab`). The grab is
    /// the keyboard's focus.
    fn popup_grab(&mut self, popup: PopupSurface, serial: Serial) {
        let focus = self.seat.keyboard_focus();
        let nested = popup.parent().is_some_and(|parent| {
            focus.as_ref() == Some(&parent) && self.grabs.contains(&(parent.id(), serial))
        });
        if self.pressed == Some(serial) || nested {
            self.grabs.push((popup.wl_surface().id(), serial));
            self.seat.set_keyboard_focus(Some(popup.wl_surface()));
        } else {
            self.said.push(format!(
                "a popup's grab was refused: it named the serial {}, and the last press was {:?}",
                u32::from(serial),
                self.pressed.map(u32::from)
            ));
            popup.send_popup_done();
        }
    }

    /// Acts on no request of a window's: a component's windows are placed
    /// by its role, and what they ask of the kind is ignored, as xdg-shell
    /// has it.
    fn acts_on(&self, _request: &WindowRequest) -> bool {
        false
    }
}

/// The pointer's image a client sets is said, never drawn. The world
/// serves no pointer constraints, so no client holds a lock it could let
/// go of: an unlock moves nothing.
impl SeatHandler for Compositor {
    fn cursor_image(&mut self, _image: CursorImage) {
        self.said.push(String::from("the pointer's image was set"));
    }

    fn unlocked_at(&mut self, _surface: &WlSurface, _at: (f64, f64)) {}
}

/// A selection granted for the latest serial the world handed out alone,
/// an input's or a configure's, whichever came last -- the server library
/// refuses one besides to a client without the keyboard's focus -- where
/// the compositor grants one for its focused client's own last input. The
/// world offers no text input, so no copy is from a sensitive field; it
/// never locks, so the clipboard history's control is granted where it is
/// asked; it keeps no clipboard history, so no copy outlives its program;
/// and its clock stands, as it keeps no time of its own, so that a secret
/// copied stays until it is replaced. A read of a secret withheld is said.
impl SelectionHandler for Compositor {
    fn grants_selection(&self, _client: &ClientId, serial: Serial) -> bool {
        serial == self.serials.latest()
    }

    fn copies_from_sensitive_field(&self, _client: &ClientId) -> bool {
        false
    }

    fn grants_control(&self) -> bool {
        true
    }

    fn stands_in_for(&self, _client: &Client) -> bool {
        false
    }

    fn monotonic_us(&self) -> i64 {
        0
    }

    fn secret_withheld(&mut self, _client: &Client) {
        self.said
            .push(String::from("a read of a copied secret was withheld"));
    }
}

/// The bytes the world's clients have it keep, counted as the compositor
/// counts them.
impl RetainedHandler for Compositor {
    fn retained(&self) -> &Retained {
        &self.retained
    }
}

/// A drag granted for the seat's last press, as a popup's grab is; said as
/// it starts, ends or is refused.
impl DataDeviceHandler for Compositor {
    fn grants_drag(&self, _client: &ClientId, _origin: &WlSurface, serial: Serial) -> bool {
        self.pressed == Some(serial)
    }

    fn drag_refused(&mut self, _origin: &WlSurface, serial: Serial) {
        self.said.push(format!(
            "a drag was refused for the serial {}",
            u32::from(serial)
        ));
    }

    fn drag_started(&mut self) {
        self.said.push(String::from("a drag started"));
    }

    fn drag_ended(&mut self) {
        self.said.push(String::from("a drag ended"));
    }
}

/// What a component asks of the compositor is said, not acted on: the
/// world is the component's display, not a desktop of windows.
impl ShellHandler for Compositor {
    fn shell_state(&mut self) -> &mut ShellState {
        &mut self.shell
    }

    fn bound(&mut self) {
        self.said.push(String::from("the shell's global was bound"));
    }

    fn unbound(&mut self) {
        self.said
            .push(String::from("the shell's global was let go"));
    }

    fn set_overview(&mut self, shown: bool) {
        self.said.push(format!("asked: the overview shown {shown}"));
    }

    fn activate_application(&mut self, app_id: &str) {
        self.said.push(format!("asked: {app_id} activated"));
    }

    fn activate_window(&mut self, window: u32) {
        self.said.push(format!("asked: window {window} activated"));
    }

    fn close_window(&mut self, window: u32) {
        self.said.push(format!("asked: window {window} closed"));
    }

    fn switch_workspace(&mut self, index: u32) {
        self.said.push(format!("asked: workspace {index} shown"));
    }

    fn move_window_to_workspace(&mut self, window: u32, index: u32) {
        self.said
            .push(format!("asked: window {window} moved to workspace {index}"));
    }

    fn set_overview_areas(
        &mut self,
        windows: Option<Area>,
        strip: Option<Area>,
        dock: Option<Area>,
    ) {
        self.said.push(format!(
            "asked: the overview's areas {windows:?}, {strip:?} and {dock:?}"
        ));
    }

    fn click_switcher_application(&mut self, window: u32) {
        self.said.push(format!(
            "asked: the switcher's application of window {window} clicked"
        ));
    }

    fn click_switcher_window(&mut self, window: u32) {
        self.said
            .push(format!("asked: the switcher's window {window} clicked"));
    }

    fn wait_for_window(&mut self, window: u32) {
        self.said.push(format!("asked: window {window} waited for"));
    }

    fn force_quit_window(&mut self, window: u32) {
        self.said.push(format!("asked: window {window} ended"));
    }

    fn set_caption(&mut self, window: u32, _icon: WlSurface, _title: WlSurface) {
        self.said.push(format!("asked: window {window}'s caption"));
    }
}

atomos_wayland::delegate_compositor!(Compositor);
atomos_wayland::delegate_data_device!(Compositor);
atomos_wayland::delegate_shm!(Compositor);
atomos_wayland::delegate_output!(Compositor);
atomos_wayland::delegate_seat!(Compositor);
atomos_wayland::delegate_viewporter!(Compositor);
atomos_wayland::delegate_xdg_shell!(Compositor);
atomos_wayland::delegate_shell!(Compositor);

/// What the world says where it fails, which no client of it reaches: its
/// errors, a refused ask, its listening heard or missed, its end, a
/// connection the socket could not accept, and a wait missed.
#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc::RecvTimeoutError;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    use atomos_event_loop::{Generic, PostAction, Readiness, Refused};
    use atomos_journal::Priority;
    use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
    use atomos_testkit::timeout::Timeout;
    use atomos_wayland::access::ClientAccess;
    use atomos_wayland::selection::SelectionHandler;
    use atomos_wayland::socket::Accepted;
    use atomos_wayland_protocols::role::ShellRole;
    use atomos_wayland_server::Display;

    use super::{
        ASKS, Asked, Compositor, Error, FRAME, Served, World, compositor, ended, failed, failure,
        listened, until_next_refresh, why,
    };

    /// Verifies: M0.308. Technique: partition. Oracle: specification.
    #[test]
    fn each_failure_is_said() {
        let refused = std::io::Error::other("refused");
        assert_eq!(
            atomos_error::said(&Error::Directory(std::io::Error::other("full"))),
            "the world's directory could not be made: full"
        );
        assert_eq!(
            Error::Ended(String::from("its socket: taken")).to_string(),
            "the world ended before it listened: its socket: taken"
        );
        assert_eq!(
            Error::Late(Timeout::Start).to_string(),
            format!(
                "the world was not listening within {:?}",
                Timeout::Start.duration()
            )
        );
        assert_eq!(
            atomos_error::said(&failed("its loop")(refused)),
            "its loop: refused"
        );
        assert_eq!(failure(Ok::<(), std::io::Error>(()), "written"), None);
        assert_eq!(
            failure(Err::<(), _>(std::io::Error::other("gone")), "written"),
            Some(String::from("written: gone"))
        );
        assert_eq!(
            why(&Refused::Full(Asked::Input(Vec::new()))),
            "its channel holds as many asks as its bound"
        );
        assert_eq!(why(&Refused::Closed(Asked::Input(Vec::new()))), "it ended");
    }

    /// Verifies: M0.308. Technique: partition. Oracle: specification.
    #[test]
    fn the_world_s_listening_is_heard_or_missed() {
        let (asks, _asked) = atomos_event_loop::channel::<Asked>(ASKS).expect("a channel");
        assert!(listened(Ok(Ok(asks))).is_ok());
        assert!(matches!(
            listened(Ok(Err(String::from("its socket: taken")))),
            Err(Error::Ended(said)) if said == "its socket: taken"
        ));
        assert!(matches!(
            listened(Err(RecvTimeoutError::Timeout)),
            Err(Error::Late(Timeout::Start))
        ));
        assert!(matches!(
            listened(Err(RecvTimeoutError::Disconnected)),
            Err(Error::Ended(said)) if said == "without a word"
        ));
    }

    /// Verifies: M0.308. Technique: partition. Oracle: specification.
    ///
    /// What the world answers of the clipboard's history, which it offers
    /// no global of: its control granted, since the world never locks, and
    /// no copy standing in for a program gone.
    #[test]
    fn the_clipboard_s_history_is_answered_as_the_world_has_none() {
        let display = Display::<Compositor>::new(atomos_wayland::quota::IDS);
        let compositor = compositor(&display.handle(), ShellRole::Panel).expect("a compositor");
        let (stream, _other) = UnixStream::pair().expect("a pair");
        let client = display
            .handle()
            .insert_client(stream, Arc::new(ClientAccess::shell(ShellRole::Panel)))
            .expect("a client");
        assert!(SelectionHandler::grants_control(&compositor));
        assert!(!SelectionHandler::stands_in_for(&compositor, &client));
    }

    /// Verifies: R22.37. Technique: partition. Oracle: specification
    /// (D-20261227-2253-3).
    ///
    /// The world's clock stands, so that a secret copied in it stays until
    /// it is replaced, and a read of a secret withheld from a client is
    /// said, as the compositor says it.
    #[test]
    fn a_secret_s_clock_stands_and_its_withheld_read_is_said() {
        let display = Display::<Compositor>::new(atomos_wayland::quota::IDS);
        let mut compositor = compositor(&display.handle(), ShellRole::Panel).expect("a compositor");
        let (stream, _other) = UnixStream::pair().expect("a pair");
        let client = display
            .handle()
            .insert_client(stream, Arc::new(ClientAccess::shell(ShellRole::Panel)))
            .expect("a client");
        assert_eq!(SelectionHandler::monotonic_us(&compositor), 0);
        SelectionHandler::secret_withheld(&mut compositor, &client);
        assert_eq!(compositor.said, ["a read of a copied secret was withheld"]);
    }

    /// Verifies: M0.308. Technique: boundary. Oracle: specification.
    ///
    /// The next refresh counts from the world's start: a whole frame from
    /// its start and from a refresh itself, the rest of the frame from
    /// within one.
    #[test]
    fn a_frame_waits_for_the_next_refresh() {
        assert_eq!(until_next_refresh(Duration::ZERO), FRAME);
        assert_eq!(until_next_refresh(FRAME), FRAME);
        assert_eq!(until_next_refresh(FRAME * 3), FRAME);
        let into = FRAME / 3;
        assert_eq!(
            until_next_refresh(FRAME * 2 + into),
            FRAME.saturating_sub(into)
        );
        assert_eq!(until_next_refresh(FRAME.saturating_sub(into)), into);
    }

    /// Verifies: M0.308. Technique: partition. Oracle: specification.
    ///
    /// The world's thread failing is said as the world's last line, where
    /// the test reads it after the world listened, and sent to a test
    /// still waiting; ending as it should, it says nothing.
    #[test]
    fn the_world_s_end_is_said() {
        let said = Mutex::new(Vec::new());
        let (ready, listening) = mpsc::channel();
        ended(Ok(()), &ready, &said);
        assert_eq!(*said.lock().expect("said"), Vec::<String>::new());
        ended(
            Err(failed("its loop")(std::io::Error::other("gone"))),
            &ready,
            &said,
        );
        assert!(matches!(
            listening.try_recv(),
            Ok(Err(line)) if line == "its loop: gone"
        ));
        // Listened already: the test's end of `ready` is gone.
        drop(listening);
        ended(
            Err(failed("its loop")(std::io::Error::other("gone again"))),
            &ready,
            &said,
        );
        assert_eq!(
            *said.lock().expect("said"),
            [
                "the world ended: its loop: gone",
                "the world ended: its loop: gone again"
            ]
        );
    }

    /// Verifies: M0.308. Technique: partition. Oracle: specification.
    ///
    /// What the socket hands the world besides a client is said as the
    /// socket says it.
    #[test]
    fn a_connection_not_accepted_is_said() {
        let display = Display::new(atomos_wayland::quota::IDS);
        let compositor = compositor(&display.handle(), ShellRole::Panel).expect("a compositor");
        let event_loop = atomos_event_loop::EventLoop::<Served>::new().expect("a loop");
        let mut served = Served {
            display,
            compositor,
            handle: event_loop.handle(),
            sources: Vec::new(),
            waits: Vec::new(),
            ended: false,
        };
        let resumed = Accepted::Resumed((
            Priority::Notice,
            &ACCEPTING_AGAIN,
            String::from("accepted again"),
        ));
        assert_eq!(served.accepted(resumed), "accepted again");
        let pause = Duration::ZERO;
        let refused = Accepted::Refused { pause, said: None };
        assert_eq!(served.accepted(refused), "a connection was refused");
        let said = Some((
            Priority::Warning,
            &CONNECTION_NOT_ACCEPTED,
            String::from("no descriptor left"),
        ));
        assert_eq!(
            served.accepted(Accepted::Refused { pause, said }),
            "no descriptor left"
        );
    }

    /// The world's state as its thread holds it, on `event_loop`.
    fn served(event_loop: &atomos_event_loop::EventLoop<Served>) -> Served {
        let display = Display::new(atomos_wayland::quota::IDS);
        let compositor = compositor(&display.handle(), ShellRole::Panel).expect("a compositor");
        Served {
            display,
            compositor,
            handle: event_loop.handle(),
            sources: Vec::new(),
            waits: Vec::new(),
            ended: false,
        }
    }

    /// Verifies: M0.308. Technique: fault-injection -- a stream the loop
    /// refuses to watch: a regular file, which epoll refuses. Oracle:
    /// specification -- a client served is a source of the loop; one the
    /// loop refuses is never served: the display holds nothing of it, and
    /// the refusal is said.
    #[test]
    fn a_client_the_loop_refuses_is_never_served() {
        let event_loop = atomos_event_loop::EventLoop::<Served>::new().expect("a loop");
        let mut served = served(&event_loop);
        let (stream, _other) = UnixStream::pair().expect("a pair");
        let access = Arc::new(ClientAccess::shell(ShellRole::Panel));
        served.serve(stream, Arc::clone(&access)).expect("served");
        assert_eq!(served.sources.len(), 1);
        assert_eq!(Arc::strong_count(&access), 2, "the display holds it");
        let file = std::fs::File::open("/proc/self/stat").expect("a file");
        let stream = UnixStream::from(std::os::fd::OwnedFd::from(file));
        let access = Arc::new(ClientAccess::shell(ShellRole::Panel));
        let refused = served
            .serve(stream, Arc::clone(&access))
            .expect_err("a file is no source");
        assert!(
            atomos_error::said(&refused).starts_with("the kernel refused the event loop's "),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(served.sources.len(), 1);
        assert_eq!(Arc::strong_count(&access), 1, "the display holds nothing");
        assert!(!access.is_disconnected(), "never served");
    }

    /// Verifies: M0.308. Technique: fault-injection -- the display's
    /// refusal, which no connection reaches short of `u32::MAX` clients.
    /// Oracle: specification -- the socket's source leaves the loop: the
    /// loop holds no source of its token after.
    #[test]
    fn a_socket_the_display_refused_leaves_the_loop() {
        let event_loop = atomos_event_loop::EventLoop::<Served>::new().expect("a loop");
        let served = served(&event_loop);
        let (stream, _other) = UnixStream::pair().expect("a pair");
        let token = served
            .handle
            .insert_source(
                Generic::<_, std::io::Error>::new(stream),
                |_: Readiness, _: &mut Served| Ok(PostAction::Continue),
            )
            .expect("watched");
        let refused = std::io::Error::from(std::io::ErrorKind::OutOfMemory);
        let said = super::served_as(&served.handle, token, Err(refused)).expect_err("refused");
        assert_eq!(said.kind(), std::io::ErrorKind::OutOfMemory);
        assert!(matches!(
            served.handle.remove(token),
            Err(atomos_event_loop::Error::Stale)
        ));
    }

    /// Verifies: M0.308. Technique: partition. Oracle: specification.
    ///
    /// A wait missed says what was waited for and what the world showed.
    #[test]
    fn a_wait_missed_says_what_the_world_showed() {
        let world = World::listening(ShellRole::Panel).expect("the world");
        let missed = world.missed("the bar", Timeout::Answer).to_string();
        assert!(missed.starts_with("the bar was not seen within 30s; the world showed Some(Shown { windows: [], menus: [] })"), "{missed}");
    }
}
