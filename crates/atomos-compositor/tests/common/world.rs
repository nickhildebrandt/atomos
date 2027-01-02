// SPDX-License-Identifier: GPL-3.0-or-later

//! A session and a Wayland client of it in one thread: the client speaks
//! the protocol through `wayland-client`, the session runs its frames on
//! the clock of its screen, and the screen -- headless, unless a test
//! brings its own -- is read back.
//!
//! A headless world's screen presents on a clock the test moves
//! ([`Stepped`]), which the world moves on to each time the session names
//! as its next ([`World::until`]): what it draws when follows from the
//! steps the test takes alone, never from how fast the machine runs them,
//! and nothing waits for real time to pass. A world on a screen a test
//! brings runs on that screen's clock, unless the test hands it the
//! stepped clock the screen reads ([`World::serving_stepped`]).

use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::FileExt as _;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_compositor::headless::Headless;
use atomos_compositor::input::Event;
use atomos_compositor::kiosk::Kiosk;
use atomos_compositor::lock_record::Record;
use atomos_compositor::paint::{self, View};
use atomos_compositor::session::{Screen, Seat, Session};
use atomos_compositor::shell::HandedRole;
use atomos_display_scale::Scale;
use atomos_journal::Priority;
use atomos_journal::detail::Detail;
use atomos_syscall::time::{
    Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
    timerfd_settime,
};
use atomos_testkit::timeout::Timeout;
use atomos_wayland::access::SandboxIdentity;
use atomos_wayland::compositor::COMPOSITOR_VERSION;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::socket::{Accepted, ListeningSocketSource};
use atomos_wayland_protocols::atomos_keys::client::{atomos_keyboard_v1, atomos_keys_v1};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::tablet::client::{
    zwp_tablet_manager_v2, zwp_tablet_pad_dial_v2, zwp_tablet_pad_group_v2, zwp_tablet_pad_ring_v2,
    zwp_tablet_pad_strip_v2, zwp_tablet_pad_v2, zwp_tablet_seat_v2, zwp_tablet_tool_v2,
    zwp_tablet_v2,
};
use atomos_wayland_protocols::text_input::client::{zwp_text_input_manager_v3, zwp_text_input_v3};
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_v1;
use atomos_wayland_protocols::xdg_dialog::client::{xdg_dialog_v1, xdg_wm_dialog_v1};
use atomos_wayland_protocols::xdg_session_management::client::{
    xdg_session_manager_v1, xdg_session_v1, xdg_toplevel_session_v1,
};
use atomos_wayland_protocols::xdg_shell::client::{
    xdg_popup, xdg_positioner, xdg_surface, xdg_toplevel, xdg_wm_base,
};
use atomos_wayland_protocols::xdg_toplevel_tag::client::xdg_toplevel_tag_manager_v1;
use atomos_wayland_server::Resource as _;
use wayland_client::backend::WaylandError;
use wayland_client::protocol::{
    wl_buffer, wl_callback, wl_compositor, wl_keyboard, wl_output, wl_pointer, wl_region,
    wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_subcompositor, wl_subsurface, wl_surface,
    wl_touch,
};
use wayland_client::{
    Connection, Dispatch, EventQueue, Proxy as _, QueueHandle, WEnum, delegate_noop,
};

use super::clock::Stepped;
use super::keyboard::us;
use super::readable::readable;
use super::session_loop::SessionLoop;

/// The screen's size in the tests.
pub(crate) const WIDTH: u32 = 320;
/// The screen's height in the tests.
pub(crate) const HEIGHT: u32 = 240;

/// The whole screen, [`WIDTH`] by [`HEIGHT`] at the origin: the one
/// head's area as the session lays it out, and its work area.
pub(crate) fn whole() -> Rectangle<Logical> {
    Rectangle::new(
        Point::new(0, 0),
        Size::new(
            i32::try_from(WIDTH).expect("a width"),
            i32::try_from(HEIGHT).expect("a height"),
        ),
    )
}

/// The longest a test waits for anything: the session, in the test's own
/// thread, answers.
const PATIENCE: Duration = Timeout::Answer.duration();

/// How many dispatches one pump makes at most while a client is ready: one
/// dispatch reads a client once (`atomos_wayland_server::bounds::READS`),
/// and the loop turns again while one is ([`Session::clients_ready`]).
const MOST_DISPATCHES: usize = 1024;

/// How many of the session's last lines a wait that missed says.
const SAID_AT_A_MISS: usize = 12;

/// How many steps in a row [`World::step`] lets the session name a time
/// its clock already reached: work due at one instant takes a few turns at
/// the most, a frame and its presentation.
const UNMOVED_STEPS: u32 = 64;

/// A headless screen of `width` x `height` at `refresh_millihertz` on a
/// stepped clock of its own, its vertical blanks falling on the clock's
/// start; and the clock, for the world the screen's session serves
/// ([`World::serving_stepped`]).
pub(crate) fn stepped_headless(
    width: u32,
    height: u32,
    refresh_millihertz: u32,
) -> (Headless, Stepped) {
    stepped_headless_at(width, height, Scale::ONE, refresh_millihertz)
}

/// [`stepped_headless`] of an output shown at `scale`.
pub(crate) fn stepped_headless_at(
    width: u32,
    height: u32,
    scale: Scale,
    refresh_millihertz: u32,
) -> (Headless, Stepped) {
    let clock = Stepped::new();
    let screen = Headless::new(
        atomos_graphics::Size { width, height },
        scale,
        refresh_millihertz,
        clock.moved(),
    )
    .expect("a headless screen");
    (screen, clock)
}

/// An empty memfd, as a client makes a pool's file: the only kind of file
/// the compositor takes as a pool.
fn memory() -> std::fs::File {
    std::fs::File::from(
        atomos_syscall::fs::memfd_create(
            "atomos-compositor-test",
            atomos_syscall::fs::MemfdFlags::empty(),
        )
        .expect("a memfd"),
    )
}

/// A memory file of `length` bytes, every four of them `pixel`
/// (ARGB8888, little-endian), made by whole copies, not byte by byte: the
/// tests of the reads' share make sixteen buffers of 33 MB.
pub(crate) fn filled(length: i32, pixel: u32) -> std::fs::File {
    let mut file = memory();
    let bytes = usize::try_from(length).expect("a length");
    let mut pixels = pixel.to_le_bytes().repeat(bytes.div_ceil(4));
    pixels.truncate(bytes);
    file.write_all(&pixels).expect("the pixels written");
    file
}

/// What the client has been told.
#[derive(Debug, Default)]
pub(crate) struct Told {
    /// The globals' names and interfaces.
    pub(crate) globals: Vec<(u32, String, u32)>,
    /// The last `xdg_surface` configure's serial, not yet acknowledged.
    pub(crate) configure: Option<u32>,
    /// The toplevel configures: size and states.
    pub(crate) toplevel: Vec<(i32, i32, Vec<u8>)>,
    /// The bounds the toplevel was told.
    pub(crate) bounds: Option<(i32, i32)>,
    /// Frame callbacks answered: their times.
    pub(crate) done: Vec<u32>,
    /// Buffers released.
    pub(crate) released: usize,
    /// The output's mode.
    pub(crate) mode: Option<(i32, i32, i32)>,
    /// Popups dismissed.
    pub(crate) popups_done: usize,
    /// Whether the connection was ended by a protocol error.
    pub(crate) ended: bool,
    /// What the seat's keyboard and pointer were told, a line an event,
    /// surfaces by their protocol ids.
    pub(crate) heard: Vec<String>,
    /// The keymap's text, once told.
    pub(crate) keymap: Option<String>,
    /// The serial of the last key or button press told.
    pub(crate) pressed: Option<u32>,
    /// The serial of the last key's release told.
    pub(crate) key_released: Option<u32>,
    /// The serial of the last modifiers told.
    pub(crate) modifiers: Option<u32>,
    /// The serial of the last pointer entry told.
    pub(crate) entered: Option<u32>,
    /// Each toplevel configure: the toplevel's protocol id, and whether
    /// it says the window is activated.
    pub(crate) activated: Vec<(u32, bool)>,
    /// The last popup configure: where and how large.
    pub(crate) placed: Option<(i32, i32, i32, i32)>,
    /// How often a toplevel was asked to close.
    pub(crate) closed: usize,
    /// What the last toplevel was told it may ask (`wm_capabilities`).
    pub(crate) capabilities: Vec<u32>,
    /// What the session lock was told: `locked` or `finished`, in order.
    pub(crate) lock: Vec<&'static str>,
    /// Each lock surface's configures: the serial, the width and height.
    pub(crate) lock_configures: Vec<(u32, u32, u32)>,
    /// What each presentation feedback was told, in order.
    pub(crate) feedback: Vec<Feedback>,
    /// The clock the presentation times are of.
    pub(crate) clock: Option<u32>,
    /// The last preferred fractional scale told, in 120ths.
    pub(crate) preferred_scale: Option<u32>,
    /// What the surfaces were told, a line an event, surfaces and outputs
    /// by their protocol ids: `enter 3 7`, `leave 3 7`, `buffer scale 3 2`.
    pub(crate) surfaces: Vec<String>,
    /// The activation tokens told, in order.
    pub(crate) tokens: Vec<String>,
    /// Each clipboard selection the data devices were told of, in order.
    pub(crate) selections: Vec<Option<wayland_client::protocol::wl_data_offer::WlDataOffer>>,
    /// Each clipboard selection the data-control devices were told of.
    pub(crate) controlled: Vec<
        Option<atomos_wayland_protocols::ext_data_control::client::ext_data_control_offer_v1::ExtDataControlOfferV1>,
    >,
    /// Each primary selection the primary selection devices were told of.
    pub(crate) primary_selections: Vec<
        Option<atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_offer_v1::ZwpPrimarySelectionOfferV1>,
    >,
    /// The offer of the drag that entered last, if it carried one.
    pub(crate) drag_offer: Option<wayland_client::protocol::wl_data_offer::WlDataOffer>,
    /// Each `send` the client's sources were asked for: the mime type and
    /// the descriptor to write the data to.
    pub(crate) sends: Vec<(String, std::os::fd::OwnedFd)>,
    /// Whether the client leaves pings unanswered: a client that stopped.
    /// Answered at once otherwise, as a client that runs answers.
    pub(crate) silent: bool,
    /// The pings told, in order: the `xdg_wm_base` asking and the serial,
    /// for a silent client to answer late.
    pub(crate) pings: Vec<(xdg_wm_base::XdgWmBase, u32)>,
    /// What the sessions of xdg-session-management and their windows were
    /// told, a line an event, in order: `created <id>`, `restored`,
    /// `replaced`, `window restored <protocol id>`; and `configure` for
    /// each toplevel configure, so that the order of the two is read.
    pub(crate) sessions: Vec<String>,
    /// Each motion's end told (`atomos_motion_v1.done`), in order: the
    /// motion object's protocol id and the time, in microseconds.
    pub(crate) motions_ended: Vec<(u32, u64)>,
}

/// What a presentation feedback was told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Feedback {
    /// Presented: the time in microseconds, the refresh in nanoseconds,
    /// the retrace counter and the flags' bits.
    Presented {
        /// The time, in microseconds of the clock told.
        time_us: u64,
        /// The refresh interval, in nanoseconds.
        refresh_ns: u32,
        /// The output's retrace counter.
        sequence: u64,
        /// The flags' bits.
        flags: u32,
    },
    /// The content was never shown.
    Discarded,
}

impl Told {
    /// Takes the lines heard since the last call.
    pub(crate) fn take_heard(&mut self) -> Vec<String> {
        std::mem::take(&mut self.heard)
    }
}

/// A second client of the same session: [`World::as_guest`] lends it the
/// world's helpers.
pub(crate) struct Guest {
    connection: Connection,
    queue: EventQueue<Told>,
    /// What it was told.
    pub(crate) told: Told,
}

/// A session with one client.
pub(crate) struct World<S: Screen = Headless> {
    /// The session.
    pub(crate) session: Session<S>,
    /// The client's connection.
    pub(crate) connection: Connection,
    /// Its event queue.
    pub(crate) queue: EventQueue<Told>,
    /// What it was told.
    pub(crate) told: Told,
    /// The clock the session's screen reads, where the test moves it: the
    /// session's deadlines are reached by moving it there, not waited for.
    stepped: Option<Stepped>,
    /// How many steps in a row found the session's time already reached
    /// ([`World::step`]).
    unmoved: u32,
    /// The directory the session places its clients' processes and ends
    /// their apps' units under unless a test names its own, empty but for
    /// the processes a test places ([`World::place`]): Force Quit reaches
    /// nothing of the machine the test runs on (CONTRIBUTING §7), and a
    /// client is of no app, whatever unit the test runs in.
    places: tempfile::TempDir,
    /// What launches the windows [`World::shown`] shows.
    launcher: Launcher,
    /// The session's own loop, which [`World::rest`] waits in.
    session_loop: SessionLoop<S>,
}

/// What a world's windows are launched by: the shell's launcher, which
/// starts the app the person chose with a token of its own in
/// `XDG_ACTIVATION_TOKEN` (the rulebook's R22.88: a window is focused as it
/// shows for a token, never for showing). A component of its own role, so
/// that no part of the shell -- the overview's, the bar's -- is served
/// beside the test's.
enum Launcher {
    /// None is needed: the kiosk's program and the greeter are focused as
    /// their windows show.
    Unneeded,
    /// Not yet connected.
    Unasked,
    /// The launcher's connection, a component of the shell's.
    Connected(Box<Guest>),
}

/// A process of the test's own that clients are connected as
/// ([`held_connections`]): this test binary run for [`HOLDING`]'s test
/// alone, which connected to a listening socket of the test's, handed its
/// ends of the connections over to the test on its standard input, a
/// socket, and is held still -- and killed should the test's thread end
/// first -- until the test lets it go ([`Held::let_go`]) or it is dropped,
/// then ended and waited for. The kernel names it at its connections'
/// other end, as it names a client of the compositor's socket, whoever
/// holds the end since: each connection's caller, read once as the socket
/// accepts it.
pub(crate) struct Held {
    process: std::process::Child,
    /// The test's end of the socket on the process's standard input: the
    /// process ends by itself once it is closed.
    handing: Option<UnixStream>,
}

/// What an accept hands over as the caller of a connection of a socket pair
/// the test made, where the test names none: the pair names the test's own
/// process, which no client of the world's is to be taken for -- never
/// placed, nor ended at the person's word --, so none, as for a process
/// gone before it was named.
pub(crate) fn uncalled() -> Result<atomos_peer::Caller, atomos_peer::Refusal> {
    Err(atomos_peer::Refusal::Gone)
}

/// A connection a held process made ([`Held`]): the compositor's end as
/// the listening socket accepted it, with its caller, and the client's end
/// the process handed over, which the test speaks through.
pub(crate) struct HeldConnection {
    accepted: Accepted,
    near: UnixStream,
}

/// The test a held process runs ([`Held`]), which every test program that
/// connects one declares and whose body is [`hold_where_asked`], and the
/// variable that makes it one: the connections to make and the socket.
pub(crate) const HOLDING: (&str, &str) = (
    "a_held_process_connects_when_it_is_one",
    "ATOMOS_COMPOSITOR_TEST_HOLDING",
);

/// The held process's part ([`Held`]): where [`HOLDING`]'s variable is set,
/// connects as many times as it says to the socket it names, hands each
/// end over on its standard input -- closing its own, so that the test's
/// is the connection's one end --, and is held still until that input
/// ends or it is ended; nothing where it is not.
pub(crate) fn hold_where_asked() {
    let Some(asked) = std::env::var_os(HOLDING.1) else {
        return;
    };
    let asked = asked.into_string().expect("text");
    let (count, socket) = asked.split_once('\n').expect("a count and a socket");
    let count: usize = count.parse().expect("a count");
    let handing = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .expect("the test's socket");
    for _ in 0..count {
        let end = UnixStream::connect(socket).expect("connected");
        atomos_syscall::net::sendmsg(
            &handing,
            b"x",
            &[end.as_fd()],
            atomos_syscall::net::SendFlags::empty(),
        )
        .expect("handed over");
    }
    let mut all = Vec::new();
    let _read = UnixStream::from(handing).read_to_end(&mut all);
}

impl Held {
    /// A process held still, connected `count` times to the socket at
    /// `socket`, handing the ends over on `handing`, its standard input.
    fn connecting(count: usize, socket: &std::path::Path) -> Self {
        let asked = format!("{count}\n{}", socket.display());
        let (handing, handed) = UnixStream::pair().expect("a socket pair");
        let process = atomos_testkit::run::orphanless(std::env::current_exe().expect("this test"))
            .args(["--exact", HOLDING.0, "--test-threads=1"])
            .env(HOLDING.1, asked)
            .stdin(OwnedFd::from(handed))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("a process of the test's own");
        Self {
            process,
            handing: Some(handing),
        }
    }

    /// Its number.
    pub(crate) fn id(&self) -> u32 {
        self.process.id()
    }

    /// The process, to wait for or ask after.
    pub(crate) fn process(&mut self) -> &mut std::process::Child {
        &mut self.process
    }

    /// Its standard input ended: it ends by itself, as a process that
    /// connected and handed its connection on does.
    pub(crate) fn let_go(&mut self) {
        self.handing = None;
    }

    /// Ended and waited for: its number free for any process.
    pub(crate) fn end(mut self) {
        self.ended();
    }

    /// Ends it, and waits for it.
    fn ended(&mut self) {
        let _killed = self.process.kill();
        let _waited = self.process.wait();
    }

    /// The end of one of its connections it handed over, within the bound
    /// of a start.
    fn handed(&self) -> UnixStream {
        let handing = self.handing.as_ref().expect("held");
        assert!(
            atomos_testkit::peers::readable(handing, Timeout::Start),
            "no end handed over within the bound of a start"
        );
        let mut byte = [0_u8; 1];
        let received = atomos_syscall::net::recvmsg(
            handing,
            &mut byte,
            atomos_syscall::net::RecvFlags::empty(),
        )
        .expect("an end handed over");
        let near = received
            .descriptors
            .into_iter()
            .next()
            .expect("the client's end");
        UnixStream::from(near)
    }
}

/// A process of the test's own, held still ([`Held`]), and its `N`
/// connections to a listening socket as the compositor's accepts them,
/// each with its caller.
pub(crate) fn held_connections<const N: usize>() -> (Held, [HeldConnection; N]) {
    let directory = tempfile::tempdir().expect("a directory");
    let socket = ListeningSocketSource::bind(directory.path(), "held").expect("bound");
    let mut accepting = atomos_event_loop::EventLoop::<Vec<Accepted>>::new().expect("a loop");
    accepting
        .handle()
        .insert_source(socket, |accepted, taken: &mut Vec<Accepted>| {
            taken.push(accepted);
        })
        .expect("the socket in the loop");
    let held = Held::connecting(N, &directory.path().join("held"));
    let mut taken = Vec::new();
    let until = Instant::now() + Timeout::Start.duration();
    while taken.len() < N {
        assert!(Instant::now() < until, "the held process never connected");
        accepting
            .dispatch_until(Some(until), &mut taken)
            .expect("the socket accepted");
    }
    // The ends handed over in the order the process connected, which is
    // the order the socket accepted them in.
    let connections: Vec<HeldConnection> = taken
        .into_iter()
        .map(|accepted| {
            assert!(
                matches!(accepted, Accepted::Client { .. }),
                "a connection accepted: {accepted:?}"
            );
            HeldConnection {
                accepted,
                near: held.handed(),
            }
        })
        .collect();
    let Ok(connections) = connections.try_into() else {
        panic!("as many connections as asked");
    };
    (held, connections)
}

impl HeldConnection {
    /// The connection accepted, as the listening socket handed it over,
    /// and the client's end.
    pub(crate) fn into_parts(self) -> (Accepted, UnixStream) {
        (self.accepted, self.near)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.ended();
    }
}

/// A window of the client: its surface, roles and buffer.
pub(crate) struct Window {
    /// The surface.
    pub(crate) surface: wl_surface::WlSurface,
    /// Its `xdg_surface`.
    pub(crate) xdg_surface: xdg_surface::XdgSurface,
    /// Its toplevel.
    pub(crate) toplevel: xdg_toplevel::XdgToplevel,
}

impl World {
    /// A headless session of the tests' size at `refresh_millihertz`, and a
    /// client connected to it that has bound every global.
    pub(crate) fn new(refresh_millihertz: u32) -> Self {
        Self::sized(WIDTH, HEIGHT, refresh_millihertz)
    }

    /// [`World::new`], its own client one of the app `app`
    /// ([`World::as_app`]); and the process that client is connected as.
    pub(crate) fn of_app(refresh_millihertz: u32, app: &str) -> (Self, Held) {
        let mut world = Self::new(refresh_millihertz);
        let held = world.as_app(app);
        (world, held)
    }

    /// A headless session of `width` x `height` at `refresh_millihertz`,
    /// and a client as [`World::new`] makes it.
    pub(crate) fn sized(width: u32, height: u32, refresh_millihertz: u32) -> Self {
        Self::headless(width, height, Scale::ONE, refresh_millihertz, None)
    }

    /// A headless session of `width` x `height` pixels shown at `scale`, at
    /// 60 Hz, and a client as [`World::new`] makes it.
    pub(crate) fn scaled(width: u32, height: u32, scale: Scale) -> Self {
        Self::headless(width, height, scale, 60_000, None)
    }

    /// A headless session of the tests' size at 60 Hz on `seat`, logind's,
    /// and a client as [`World::new`] makes it.
    pub(crate) fn on_seat(seat: Seat) -> Self {
        Self::headless(WIDTH, HEIGHT, Scale::ONE, 60_000, Some(seat))
    }

    /// A headless session of the tests' size at 60 Hz on a stepped clock
    /// of its own, whose lock is kept in `record` and starts as it says,
    /// before any client connects (`Session::keep_lock`), and a client as
    /// [`World::new`] makes it.
    pub(crate) fn kept(record: Record) -> Self {
        let (screen, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
        let mut session = Session::new(screen, us(), None).expect("a session");
        session.keep_lock(record);
        Self::serving_stepped(session, clock)
    }

    /// A headless session of the tests' size at 60 Hz on a stepped clock
    /// of its own, saying its diagnosis at `detail` rather than the
    /// process's (`Session::set_detail`), and a client as [`World::new`]
    /// makes it.
    pub(crate) fn detailed(detail: Detail) -> Self {
        let (screen, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
        let mut session = Session::new(screen, us(), None).expect("a session");
        session.set_detail(detail);
        Self::serving_stepped(session, clock)
    }

    /// A headless session of `width` x `height` pixels at `scale` and
    /// `refresh_millihertz` on a stepped clock of its own, on `seat` where
    /// it is logind's, and a client.
    fn headless(
        width: u32,
        height: u32,
        scale: Scale,
        refresh_millihertz: u32,
        seat: Option<Seat>,
    ) -> Self {
        let (screen, clock) = stepped_headless_at(width, height, scale, refresh_millihertz);
        let session = Session::new(screen, us(), seat).expect("a session");
        Self::serving_stepped(session, clock)
    }

    /// The screen's pixel at `x`, `y`, as RGBA.
    pub(crate) fn pixel(&mut self, x: u32, y: u32) -> [u8; 4] {
        let pixels = self.session.screen().read().expect("the screen read back");
        pixel(&pixels, WIDTH, x, y)
    }
}

/// The pixel at `x`, `y` of a picture `width` pixels wide, as RGBA.
pub(crate) fn pixel(pixels: &[u8], width: u32, x: u32, y: u32) -> [u8; 4] {
    let at = usize::try_from((y * width + x) * 4).expect("an index");
    pixels[at..at + 4].try_into().expect("four bytes")
}

impl<S: Screen + 'static> World<S> {
    /// One turn of the session on its own loop, as the compositor turns it
    /// ([`atomos_compositor::session::turn`]): blocked until one of the
    /// loop's sources has something or the session's deadline comes,
    /// `longest` at most; then what is due done.
    pub(crate) fn turn_on_its_loop(&mut self, longest: Duration) {
        self.session_loop
            .turn(&mut self.session, Instant::now() + longest);
    }

    /// `session`, and a client as [`World::new`] makes it.
    pub(crate) fn serving(mut session: Session<S>) -> Self {
        let (connection, queue) = connect(&mut session, None);
        Self::of_client(session, connection, queue, None)
    }

    /// `session`, whose screen reads `clock`, and a client as
    /// [`World::new`] makes it: the session's deadlines are reached by
    /// moving `clock` there, from the client's introduction on.
    pub(crate) fn serving_stepped(mut session: Session<S>, clock: Stepped) -> Self {
        let (connection, queue) = connect(&mut session, None);
        Self::of_client(session, connection, queue, Some(clock))
    }

    /// [`World::serving_stepped`], its client served in `role` as a shell's
    /// component is.
    pub(crate) fn shell_stepped(mut session: Session<S>, role: ShellRole, clock: Stepped) -> Self {
        let (connection, queue) = connect(&mut session, Some(role));
        Self::of_client(session, connection, queue, Some(clock))
    }

    /// `session` made a kiosk's as `kiosk` says, and a client connected to
    /// it as the kiosk's program connects.
    pub(crate) fn kiosk(session: Session<S>, kiosk: Kiosk) -> Self {
        Self::kiosk_on(session, kiosk, None)
    }

    /// [`World::kiosk`], the session's screen reading `clock`, as
    /// [`World::serving_stepped`] has it.
    pub(crate) fn kiosk_stepped(session: Session<S>, kiosk: Kiosk, clock: Stepped) -> Self {
        Self::kiosk_on(session, kiosk, Some(clock))
    }

    /// `session` made a kiosk's, and its program's client, on `stepped`
    /// where the test moves the screen's clock.
    fn kiosk_on(mut session: Session<S>, kiosk: Kiosk, stepped: Option<Stepped>) -> Self {
        session.set_kiosk(kiosk, session.now_us().expect("the clock"));
        let (client, server) = UnixStream::pair().expect("a socket pair");
        session.accept(Accepted::Client {
            stream: server,
            caller: uncalled(),
        });
        let connection = Connection::from_socket(client).expect("a connection");
        let queue = connection.new_event_queue();
        let mut world = Self::of_client(session, connection, queue, stepped);
        world.launcher = Launcher::Unneeded;
        world
    }

    /// `session` made a greeter's, its screen reading `clock`, and a client
    /// connected to it as the greeter is: on a socket the session serves in
    /// the greeter's role.
    pub(crate) fn greeter(mut session: Session<S>, clock: Stepped) -> Self {
        let (client, server) = UnixStream::pair().expect("a socket pair");
        session.set_greeter();
        session
            .insert_shell_client(server, HandedRole::Greeter, None)
            .expect("the greeter served");
        let connection = Connection::from_socket(client).expect("a connection");
        let queue = connection.new_event_queue();
        let mut world = Self::of_client(session, connection, queue, Some(clock));
        world.launcher = Launcher::Unneeded;
        world
    }

    /// `session` and its client on `connection`, introduced -- on
    /// `stepped` already, where the test moves the screen's clock.
    fn of_client(
        mut session: Session<S>,
        connection: Connection,
        queue: EventQueue<Told>,
        stepped: Option<Stepped>,
    ) -> Self {
        let places = tempfile::tempdir().expect("an empty directory");
        session
            .desktop_mut()
            .place_units_under(atomos_compositor::desktop::Placing {
                processes: places.path().to_owned(),
                groups: places.path().to_owned(),
            });
        let session_loop = SessionLoop::new(&mut session);
        let mut world = Self {
            session,
            connection,
            queue,
            told: Told::default(),
            stepped,
            unmoved: 0,
            places,
            launcher: Launcher::Unasked,
            session_loop,
        };
        world.introduce();
        world
    }
}

impl<S: Screen> World<S> {
    /// The client asks for the globals, and waits for them and the
    /// output's mode.
    fn introduce(&mut self) {
        let handle = self.handle();
        let _registry = self.connection.display().get_registry(&handle, ());
        self.until(
            |told| told.mode.is_some(),
            "the globals and the output's mode",
        );
    }

    /// A second client, connected and introduced.
    pub(crate) fn guest(&mut self) -> Guest {
        let (connection, queue) = connect(&mut self.session, None);
        self.introduced(connection, queue)
    }

    /// A client of the sandboxed app `org.example.Flood`'s instance
    /// `instance`, connected and introduced: a holder of its own
    /// (`atomos_wayland::clients::connections::Holder::Sandbox`), whereas
    /// every other client of the tests' one process shares one.
    pub(crate) fn sandboxed(&mut self, instance: &str) -> Guest {
        let (client, server) = UnixStream::pair().expect("a socket pair");
        self.session.accept_sandboxed(
            Accepted::Client {
                stream: server,
                caller: uncalled(),
            },
            SandboxIdentity {
                engine: Some(String::from("de.ts13.atomos.sandbox")),
                app_id: Some(String::from("org.example.Flood")),
                instance_id: Some(String::from(instance)),
            },
        );
        self.guest_on(client)
    }

    /// A component of the shell in `role`, connected on a socket of its
    /// own, served in that role as the compositor serves a connection its
    /// unit judged a component's, and introduced.
    pub(crate) fn shell(&mut self, role: ShellRole) -> Guest {
        let (connection, queue) = connect(&mut self.session, Some(role));
        self.introduced(connection, queue)
    }

    /// A component of the shell in `role`, as [`World::shell`] connects
    /// one, that said nothing on its connection yet.
    pub(crate) fn shell_silent(&mut self, role: ShellRole) -> Guest {
        let (connection, queue) = connect(&mut self.session, Some(role));
        Guest {
            connection,
            queue,
            told: Told::default(),
        }
    }

    /// `guest`, silent so far, told the globals.
    pub(crate) fn introduce_guest(&mut self, guest: &mut Guest) {
        self.as_guest(guest, Self::introduce);
    }

    /// A client of the app `app`, connected as [`World::placed_guest`]
    /// connects one, in the app's own unit (`app-<app>.service`).
    pub(crate) fn app_guest(&mut self, app: &str) -> (Guest, Held) {
        self.placed_guest(&atomos_app_id::app_unit(app))
    }

    /// The world's own client made one of the app `app`, as
    /// [`World::app_guest`] connects one: the client it had is gone, with
    /// all that was made on it. The process it is connected as.
    pub(crate) fn as_app(&mut self, app: &str) -> Held {
        let (mut guest, held) = self.app_guest(app);
        self.swap(&mut guest);
        held
    }

    /// The world's own client made one a process of the test's own, held
    /// still, connected as the session accepts one from its socket, the
    /// kernel naming that process its caller ([`held_connections`]): the
    /// client it had is gone, with all that was made on it. The process.
    pub(crate) fn as_held(&mut self) -> Held {
        let (held, [connection]) = held_connections();
        let mut guest = self.guest_by(connection);
        self.swap(&mut guest);
        held
    }

    /// A client connected as the session accepts one from its socket, by
    /// a process of the test's own placed in the unit `unit` of the apps'
    /// slice ([`World::placed_connections`]), and introduced; and that
    /// process.
    pub(crate) fn placed_guest(&mut self, unit: &str) -> (Guest, Held) {
        let (held, [connection]) = self.placed_connections(unit);
        (self.guest_by(connection), held)
    }

    /// The client of `connection`, as a listening socket accepted it --
    /// the kernel naming the process that connected it, its caller --,
    /// served as the session serves one from its socket, and introduced.
    pub(crate) fn guest_by(&mut self, connection: HeldConnection) -> Guest {
        let (accepted, near) = connection.into_parts();
        self.session.accept(accepted);
        self.guest_on(near)
    }

    /// A process of the test's own, held still, placed in the unit `unit`
    /// of the apps' slice ([`World::place`]), and its `N` connections to a
    /// listening socket as the compositor's accepts them, each with its
    /// caller ([`Held`]).
    pub(crate) fn placed_connections<const N: usize>(
        &self,
        unit: &str,
    ) -> (Held, [HeldConnection; N]) {
        let (held, connections) = held_connections();
        self.place(held.id(), unit);
        (held, connections)
    }

    /// The process numbered `pid` placed in the unit `unit` of the apps'
    /// slice of the person's manager -- the test's own user's, as the
    /// session's --, as the kernel says it is under the world's places,
    /// and the unit's group made there.
    pub(crate) fn place(&self, pid: u32, unit: &str) {
        let group = atomos_peer::group_of(
            atomos_testkit::peers::own_uid(),
            &atomos_peer::UserUnit {
                slice: atomos_peer::unit::APP_SLICE,
                name: unit,
            },
        );
        std::fs::create_dir_all(self.places.path().join(group.trim_start_matches('/')))
            .expect("the unit's group");
        atomos_testkit::peers::placed(self.places.path(), pid, &group);
    }

    /// A client on `stream`, which the session already serves, introduced.
    pub(crate) fn guest_on(&mut self, stream: UnixStream) -> Guest {
        let connection = Connection::from_socket(stream).expect("a connection");
        let queue = connection.new_event_queue();
        self.introduced(connection, queue)
    }

    /// The client of `connection` and `queue`, introduced.
    fn introduced(&mut self, connection: Connection, queue: EventQueue<Told>) -> Guest {
        let mut guest = Guest {
            connection,
            queue,
            told: Told::default(),
        };
        self.as_guest(&mut guest, Self::introduce);
        guest
    }

    /// Runs `act` with `guest` as the world's client: every helper speaks
    /// for it, and pumps its connection.
    pub(crate) fn as_guest<T>(&mut self, guest: &mut Guest, act: impl FnOnce(&mut Self) -> T) -> T {
        self.swap(guest);
        let result = act(self);
        self.swap(guest);
        result
    }

    fn swap(&mut self, guest: &mut Guest) {
        std::mem::swap(&mut self.connection, &mut guest.connection);
        std::mem::swap(&mut self.queue, &mut guest.queue);
        std::mem::swap(&mut self.told, &mut guest.told);
    }

    /// The queue's handle.
    pub(crate) fn handle(&self) -> QueueHandle<Told> {
        self.queue.handle()
    }

    /// The stepped clock the session's screen reads, where it does.
    pub(crate) fn stepped(&self) -> Option<Stepped> {
        self.stepped.clone()
    }

    /// Moves the stepped clock on to the next time the session names as its
    /// own -- a frame, its presentation, a list to show -- and does there
    /// only what is due, as its own loop does with no client and no input
    /// to wake it: whether it named one. A session that names none while
    /// something still moves would sleep for ever; one that names a time
    /// already reached, turn after turn, and does nothing there would spin
    /// for ever: after [`UNMOVED_STEPS`] such steps in a row, it fails.
    pub(crate) fn step(&mut self) -> bool {
        let clock = self.stepped().expect("a world on a stepped clock");
        let Some(deadline) = self.session.deadline() else {
            return false;
        };
        self.unmoved = if deadline > clock.now() {
            0
        } else {
            self.unmoved + 1
        };
        assert!(
            self.unmoved < UNMOVED_STEPS,
            "the session names {deadline} again and again and does nothing there"
        );
        clock.reach(deadline);
        self.session
            .advance(clock.now())
            .expect("the session's frame");
        true
    }

    /// One exchange: the client's requests to the session -- dispatched
    /// while a client is ready, as the loop turns, and the client's own
    /// sent again while its socket was full --, the session's work due
    /// now, its events back to the client.
    pub(crate) fn pump(&mut self) {
        for _ in 0..MOST_DISPATCHES {
            let full = match self.connection.flush() {
                Ok(()) => false,
                // Its socket full: the session reads it, and it sends on.
                Err(WaylandError::Io(error)) if error.kind() == ErrorKind::WouldBlock => true,
                Err(_) => {
                    // The compositor ended the client: the test asks why.
                    self.told.ended = true;
                    false
                }
            };
            self.dispatched();
            if !full {
                break;
            }
        }
        let now_us = self.now_us();
        self.session.advance(now_us).expect("the session's frame");
        if let Some(guard) = self.connection.prepare_read() {
            match guard.read() {
                // Nothing to read is not an error here.
                Ok(_) => {}
                Err(WaylandError::Io(error)) if error.kind() == ErrorKind::WouldBlock => {}
                // The compositor ended the client, by an error or by
                // hanging up: the test asks why.
                Err(_) => self.told.ended = true,
            }
        }
        if self.queue.dispatch_pending(&mut self.told).is_err() {
            // The compositor ended the client: the test asks why.
            self.told.ended = true;
        }
    }

    /// Reads what the session sent the client so far, the session left
    /// alone: as a client reads between the session's turns, so that no
    /// frame is drawn before the test's next commits are sent.
    pub(crate) fn read_sent(&mut self) {
        if let Some(guard) = self.connection.prepare_read() {
            // Nothing to read is not an error here.
            let _read = guard.read();
        }
        if self.queue.dispatch_pending(&mut self.told).is_err() {
            // The compositor ended the client: the test asks why.
            self.told.ended = true;
        }
    }

    /// The session's loop turned without a wait: whether it named a
    /// client readable.
    pub(crate) fn clients_ready(&mut self) -> bool {
        self.session_loop.look(&mut self.session)
    }

    /// The clients the session's loop names ready dispatched at `now_us`,
    /// once, as a turn of the compositor's dispatches them.
    pub(crate) fn dispatch_once(&mut self, now_us: i64) {
        self.session_loop.dispatched(&mut self.session, now_us);
    }

    /// The session's clients dispatched until the loop names none ready,
    /// as the loop would turn for them.
    pub(crate) fn dispatched(&mut self) {
        for _ in 0..MOST_DISPATCHES {
            let now_us = self.now_us();
            self.session_loop.dispatched(&mut self.session, now_us);
            if !self.session_loop.look(&mut self.session) {
                return;
            }
        }
        panic!("a client was still ready after {MOST_DISPATCHES} dispatches");
    }

    /// Pumps until `done` holds, resting between pumps ([`World::rest`]);
    /// panics after the harness's patience, naming `what`.
    pub(crate) fn until(&mut self, done: impl Fn(&Told) -> bool, what: &str) {
        self.pumped_until(|world| done(&world.told), what);
    }

    /// The entries the session said, as [`super::named`] gives them,
    /// pumping and resting until one of them is an instance of `wanted`
    /// whose text starts with `opening`; panics after the harness's
    /// patience, naming them.
    pub(crate) fn said_until(
        &mut self,
        wanted: &atomos_catalogue::Entry,
        opening: &str,
    ) -> Vec<(Priority, &'static str, String)> {
        let mut said = Vec::new();
        let until = Instant::now() + Timeout::Answer.duration();
        while !said
            .iter()
            .any(|(_, message, line): &(Priority, &str, String)| {
                *message == wanted.id && line.starts_with(opening)
            })
        {
            self.pump();
            said.extend(super::named(self.session.take_said()));
            assert!(
                Instant::now() < until,
                "never said {} as {opening:?}: {said:?}",
                wanted.id
            );
            self.rest(until);
        }
        said
    }

    /// Pumps until `done` holds of the session, as [`World::until`] waits.
    pub(crate) fn until_session(&mut self, done: impl Fn(&Session<S>) -> bool, what: &str) {
        self.pumped_until(|world| done(&world.session), what);
    }

    /// Pumps until `done` holds; past [`PATIENCE`] it panics, saying
    /// whether the compositor ended the client, the line of each client it
    /// ended ([`Session::take_dropped`]) and the last lines the session
    /// said -- why a client was refused or ended, which a broken pipe alone
    /// does not tell (measurement 0476).
    fn pumped_until(&mut self, done: impl Fn(&Self) -> bool, what: &str) {
        let until = Instant::now() + PATIENCE;
        loop {
            self.pump();
            if done(self) {
                return;
            }
            if Instant::now() >= until {
                let said = self.session.take_said();
                let last = &said[said.len().saturating_sub(SAID_AT_A_MISS)..];
                let ended: Vec<String> = self
                    .session
                    .take_dropped()
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                panic!(
                    "waited in vain for {what}; the client ended: {}; the compositor \
                     ended {ended:?}; the session said {} line(s), the last: {last:?}",
                    self.told.ended,
                    said.len()
                );
            }
            self.rest(until);
        }
    }

    /// Now on the session's screen's clock.
    pub(crate) fn now_us(&self) -> i64 {
        self.session.now_us().expect("the clock")
    }

    /// The session's clock at `deadline_us`: moved there where the test
    /// moves it, waited for on the real one -- the session's own deadline,
    /// a timer of the test's armed for it as its loop's timer would be.
    pub(crate) fn reach(&self, deadline_us: i64) {
        if let Some(clock) = &self.stepped {
            clock.reach(deadline_us);
            return;
        }
        let left = Duration::from_micros(u64::try_from(deadline_us - self.now_us()).unwrap_or(0));
        // A timer of nought is disarmed: a deadline reached already is
        // waited for no more.
        if left.is_zero() {
            return;
        }
        let timer =
            timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::empty()).expect("a timer");
        timerfd_settime(
            &timer,
            TimerfdTimerFlags::empty(),
            &Itimerspec {
                it_interval: Timespec::from(Duration::ZERO),
                it_value: Timespec::from(left),
            },
        )
        .expect("the timer armed");
        assert!(
            readable(&[timer.as_fd()], Instant::now() + left + PATIENCE),
            "the session's deadline never came"
        );
    }

    /// Waits until the session's next deadline -- on a stepped clock, moved
    /// on to it at once: nothing else is due before it, so no time passes
    /// between that the session could tell -- or, where it names none or
    /// runs on the real clock, in the session's own loop for what a client
    /// or another thread sends ([`SessionLoop::wait`]: a request on the
    /// clients' sockets, a peer's ping), until its deadline or `until`,
    /// whichever comes first; a bound already passed waits for nothing but
    /// the stepped clock's move. So while a peer's answer is on its way --
    /// a client's, a bus's --, the stepped clock runs on from deadline to
    /// deadline as fast as the session meets them: a test may judge what
    /// the session did with an answer, never how much of its time passed
    /// before it came.
    pub(crate) fn rest(&mut self, until: Instant) {
        let deadline = self.session.deadline();
        if let (Some(clock), Some(deadline)) = (&self.stepped, deadline) {
            clock.reach(deadline);
            return;
        }
        // The requests the client made as it read its events go first: the
        // loop wakes for them as for any client's.
        match self.connection.flush() {
            Ok(()) => {}
            // Its socket full: the session reads it as the loop wakes.
            Err(WaylandError::Io(error)) if error.kind() == ErrorKind::WouldBlock => {}
            // The compositor ended the client: the test asks why.
            Err(_) => self.told.ended = true,
        }
        self.session_loop.wait(&mut self.session, until);
    }

    /// What a peer in another thread pings once it said something the test
    /// waits on, ending [`World::rest`]'s wait.
    pub(crate) fn waker(&self) -> atomos_event_loop::Ping {
        self.session_loop.waker()
    }

    /// Hands the session `event`, and pumps.
    pub(crate) fn input(&mut self, event: Event) {
        let now_us = self.now_us();
        self.session.input(event, now_us);
        self.pump();
    }

    /// The key `code` pressed or released.
    pub(crate) fn key(&mut self, code: u32, pressed: bool) {
        self.input(Event::Key {
            time_us: self.now_us(),
            code,
            pressed,
        });
    }

    /// The key `code` pressed and released.
    pub(crate) fn tap(&mut self, code: u32) {
        self.key(code, true);
        self.key(code, false);
    }

    /// The pointer placed at `x`, `y`.
    pub(crate) fn point(&mut self, x: f64, y: f64) {
        self.input(Event::Position {
            time_us: self.now_us(),
            x,
            y,
        });
    }

    /// The button `button` pressed or released.
    pub(crate) fn button(&mut self, button: u32, pressed: bool) {
        self.input(Event::Button {
            time_us: self.now_us(),
            button,
            pressed,
        });
    }

    /// The seat bound at version 9, a client that repeats keys itself,
    /// with its keyboard and pointer, once the keymap and the repeat are
    /// told.
    pub(crate) fn seat(
        &mut self,
    ) -> (
        wl_seat::WlSeat,
        wl_keyboard::WlKeyboard,
        wl_pointer::WlPointer,
    ) {
        self.seat_at(9)
    }

    /// The seat bound at `version`, as [`World::seat`] binds it.
    pub(crate) fn seat_at(
        &mut self,
        version: u32,
    ) -> (
        wl_seat::WlSeat,
        wl_keyboard::WlKeyboard,
        wl_pointer::WlPointer,
    ) {
        let seat: wl_seat::WlSeat = self.bind("wl_seat", version);
        let handle = self.handle();
        let keyboard = seat.get_keyboard(&handle, ());
        let pointer = seat.get_pointer(&handle, ());
        self.until(
            |told| told.heard.iter().any(|line| line.starts_with("repeat ")),
            "the keymap and the repeat",
        );
        (seat, keyboard, pointer)
    }

    /// The keys of `keyboard` resolved by `atomos_keys_v1`, from here on.
    pub(crate) fn resolving(
        &mut self,
        keyboard: &wl_keyboard::WlKeyboard,
    ) -> atomos_keyboard_v1::AtomosKeyboardV1 {
        let keys: atomos_keys_v1::AtomosKeysV1 = self.bind("atomos_keys_v1", 1);
        let resolving = keys.get_keyboard(keyboard, &self.handle(), ());
        self.pump();
        resolving
    }

    /// A window of `width` x `height`, every pixel `pixel`, shown as the
    /// person launched it: handed the launcher's token before it maps
    /// ([`World::launch`]), then mapped and drawn -- focused as it shows.
    pub(crate) fn shown(&mut self, width: i32, height: i32, pixel: u32) -> Window {
        let window = self.window();
        self.launch(&window.surface);
        self.show(&window.surface, width, height, pixel);
        window
    }

    /// A window of `width` x `height`, every pixel `pixel`, mapped and
    /// drawn on no ground of the focus's: as a program in the background
    /// shows one, with no token.
    pub(crate) fn unasked(&mut self, width: i32, height: i32, pixel: u32) -> Window {
        let window = self.window();
        self.show(&window.surface, width, height, pixel);
        window
    }

    /// The window of `surface` handed a token of the launcher's, as its client
    /// hands back the `XDG_ACTIVATION_TOKEN` it was launched with: focused
    /// as it shows, or at once where it shows already. Nothing where the
    /// session's windows need none (a kiosk's, a greeter's).
    pub(crate) fn launch(&mut self, surface: &wl_surface::WlSurface) {
        let Some(token) = self.launch_token() else {
            return;
        };
        let activation: xdg_activation_v1::XdgActivationV1 = self.bind("xdg_activation_v1", 1);
        activation.activate(super::wire(&token), surface);
    }

    /// A token the launcher asked for, as it asks one for an app the
    /// person starts: a component of the shell's is granted one whenever it
    /// asks. None where the session's windows need none.
    pub(crate) fn launch_token(&mut self) -> Option<String> {
        let mut launcher = match std::mem::replace(&mut self.launcher, Launcher::Unasked) {
            Launcher::Unneeded => {
                self.launcher = Launcher::Unneeded;
                return None;
            }
            Launcher::Unasked => Box::new(self.shell(ShellRole::Launcher)),
            Launcher::Connected(launcher) => launcher,
        };
        let token = self.as_guest(&mut launcher, |world| {
            let activation: xdg_activation_v1::XdgActivationV1 = world.bind("xdg_activation_v1", 1);
            let asked = activation.get_activation_token(&world.handle(), ());
            asked.commit();
            let told = world.told.tokens.len();
            world.until(
                |told_now| told_now.tokens.len() > told,
                "the launcher's token",
            );
            world.told.tokens[told].clone()
        });
        self.launcher = Launcher::Connected(launcher);
        Some(token)
    }

    /// `surface` given a buffer of `width` x `height`, every pixel
    /// `pixel`, committed and drawn.
    pub(crate) fn show(
        &mut self,
        surface: &wl_surface::WlSurface,
        width: i32,
        height: i32,
        pixel: u32,
    ) {
        let buffer = self.buffer(width, height, pixel);
        surface.attach(Some(&buffer), 0, 0);
        surface.damage_buffer(0, 0, width, height);
        let frames = self.told.done.len();
        let _frame = surface.frame(&self.handle(), ());
        surface.commit();
        self.until(|told| told.done.len() > frames, "the frame drawn");
    }

    /// `surface` given a buffer of `width` x `height`, every pixel
    /// `pixel`, committed, and a frame passed after it: drawn or found
    /// unchanged, whether or not a person sees `surface` -- a frame answers
    /// only the callbacks of a surface seen (rules R22.29).
    pub(crate) fn committed(
        &mut self,
        surface: &wl_surface::WlSurface,
        width: i32,
        height: i32,
        pixel: u32,
    ) {
        let buffer = self.buffer(width, height, pixel);
        surface.attach(Some(&buffer), 0, 0);
        surface.damage_buffer(0, 0, width, height);
        passed(self, surface);
    }

    /// The bound global of `interface` at `version`.
    pub(crate) fn bind<I>(&self, interface: &str, version: u32) -> I
    where
        I: wayland_client::Proxy + 'static,
        Told: Dispatch<I, ()>,
    {
        let (name, _, _) = self
            .told
            .globals
            .iter()
            .find(|(_, held, _)| held == interface)
            .unwrap_or_else(|| panic!("no global {interface}"));
        self.bind_name(*name, version)
    }

    /// The global named `name` bound at `version`, whether or not the
    /// client was told it is gone since -- as a client that has not read
    /// that yet binds it.
    pub(crate) fn bind_name<I>(&self, name: u32, version: u32) -> I
    where
        I: wayland_client::Proxy + 'static,
        Told: Dispatch<I, ()>,
    {
        self.registry()
            .bind::<I, (), Told>(name, version, &self.handle(), ())
    }

    fn registry(&self) -> wl_registry::WlRegistry {
        self.connection.display().get_registry(&self.handle(), ())
    }

    /// A surface of no role, placed at `x`, `y` on `parent` as a subsurface
    /// of it, desynchronised so that its own commits apply.
    pub(crate) fn subsurface(
        &self,
        parent: &wl_surface::WlSurface,
        x: i32,
        y: i32,
    ) -> (wl_surface::WlSurface, wl_subsurface::WlSubsurface) {
        let compositor: wl_compositor::WlCompositor =
            self.bind("wl_compositor", COMPOSITOR_VERSION);
        let subcompositor: wl_subcompositor::WlSubcompositor = self.bind("wl_subcompositor", 1);
        let handle = self.handle();
        let surface = compositor.create_surface(&handle, ());
        let subsurface = subcompositor.get_subsurface(&surface, parent, &handle, ());
        subsurface.set_position(x, y);
        subsurface.set_desync();
        (surface, subsurface)
    }

    /// A surface of no role.
    pub(crate) fn bare(&self) -> wl_surface::WlSurface {
        let compositor: wl_compositor::WlCompositor =
            self.bind("wl_compositor", COMPOSITOR_VERSION);
        compositor.create_surface(&self.handle(), ())
    }

    /// A toplevel window, configured and acknowledged, without a buffer.
    pub(crate) fn window(&mut self) -> Window {
        self.window_bound_at(6)
    }

    /// A toplevel window, configured and acknowledged, without a buffer,
    /// of `xdg_wm_base` bound at `version`.
    pub(crate) fn window_bound_at(&mut self, version: u32) -> Window {
        let compositor: wl_compositor::WlCompositor =
            self.bind("wl_compositor", COMPOSITOR_VERSION);
        let wm_base: xdg_wm_base::XdgWmBase = self.bind("xdg_wm_base", version);
        let handle = self.handle();
        let surface = compositor.create_surface(&handle, ());
        let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
        let toplevel = xdg_surface.get_toplevel(&handle, ());
        surface.commit();
        self.until(|told| told.configure.is_some(), "the first configure");
        let serial = self.told.configure.take().expect("a serial");
        xdg_surface.ack_configure(serial);
        Window {
            surface,
            xdg_surface,
            toplevel,
        }
    }

    /// A shared-memory buffer of `width` x `height` pixels, every one
    /// `pixel` (ARGB8888, as `wl_shm` counts it).
    pub(crate) fn buffer(&self, width: i32, height: i32, pixel: u32) -> wl_buffer::WlBuffer {
        self.strided(width, height, width * 4, pixel)
    }

    /// A buffer of `width` x `height` with a margin `margin` pixels wide
    /// of `outside` around pixels of `inside`: a client's surface whose
    /// shadow lies around its window geometry (ARGB8888, premultiplied, as
    /// `wl_shm` has it).
    pub(crate) fn framed(
        &self,
        (width, height): (i32, i32),
        margin: i32,
        outside: u32,
        inside: u32,
    ) -> wl_buffer::WlBuffer {
        let shm: wl_shm::WlShm = self.bind("wl_shm", 1);
        let mut file = memory();
        let bytes: Vec<u8> = (0..height)
            .flat_map(|y| (0..width).map(move |x| (x, y)))
            .flat_map(|(x, y)| {
                let within =
                    (margin..width - margin).contains(&x) && (margin..height - margin).contains(&y);
                if within { inside } else { outside }.to_le_bytes()
            })
            .collect();
        file.write_all(&bytes).expect("the pixels written");
        let handle = self.handle();
        let length = width * height * 4;
        let pool = shm.create_pool(file.as_fd(), length, &handle, ());
        let buffer = pool.create_buffer(
            0,
            width,
            height,
            width * 4,
            wl_shm::Format::Argb8888,
            &handle,
            (),
        );
        pool.destroy();
        buffer
    }

    /// A buffer as [`World::buffer`] makes it, its rows `stride` bytes
    /// apart, the bytes after each row's pixels of the same pixel.
    pub(crate) fn strided(
        &self,
        width: i32,
        height: i32,
        stride: i32,
        pixel: u32,
    ) -> wl_buffer::WlBuffer {
        self.buffer_in(&filled(stride * height, pixel), width, height, stride)
    }

    /// A buffer of `width` x `height` pixels, its rows `stride` bytes
    /// apart, in `file`, which holds them (ARGB8888): the buffers of many
    /// connections in one memory, as a program's clients may share it.
    pub(crate) fn buffer_in(
        &self,
        file: &std::fs::File,
        width: i32,
        height: i32,
        stride: i32,
    ) -> wl_buffer::WlBuffer {
        let shm: wl_shm::WlShm = self.bind("wl_shm", 1);
        let length = stride * height;
        let handle = self.handle();
        let pool = shm.create_pool(file.as_fd(), length, &handle, ());
        let buffer = pool.create_buffer(
            0,
            width,
            height,
            stride,
            wl_shm::Format::Argb8888,
            &handle,
            (),
        );
        pool.destroy();
        buffer
    }

    /// A buffer of `width` x `height` pixels, the pixel at `x`, `y` being
    /// `pixel(x, y)` (ARGB8888).
    pub(crate) fn painted(
        &self,
        width: i32,
        height: i32,
        pixel: impl Fn(i32, i32) -> u32,
    ) -> wl_buffer::WlBuffer {
        let shm: wl_shm::WlShm = self.bind("wl_shm", 1);
        let mut file = memory();
        let bytes: Vec<u8> = (0..height)
            .flat_map(|y| (0..width).map(move |x| (x, y)))
            .flat_map(|(x, y)| pixel(x, y).to_le_bytes())
            .collect();
        file.write_all(&bytes).expect("the pixels written");
        let handle = self.handle();
        let length = width * height * 4;
        let pool = shm.create_pool(file.as_fd(), length, &handle, ());
        let buffer = pool.create_buffer(
            0,
            width,
            height,
            width * 4,
            wl_shm::Format::Argb8888,
            &handle,
            (),
        );
        pool.destroy();
        buffer
    }

    /// A buffer of `width` x `height` in a pool whose memfd the test
    /// holds, to shrink it under the buffer.
    pub(crate) fn shrinkable(
        &self,
        width: i32,
        height: i32,
    ) -> (wl_buffer::WlBuffer, std::fs::File) {
        let shm: wl_shm::WlShm = self.bind("wl_shm", 1);
        let stride = width * 4;
        let file = memory();
        file.set_len(u64::try_from(stride * height).expect("a length"))
            .expect("the pool's size");
        let handle = self.handle();
        let pool = shm.create_pool(file.as_fd(), stride * height, &handle, ());
        let buffer = pool.create_buffer(
            0,
            width,
            height,
            stride,
            wl_shm::Format::Xrgb8888,
            &handle,
            (),
        );
        pool.destroy();
        (buffer, file)
    }
}

/// A client of `session`, of the public socket or a component of the
/// shell in `role`: its connection and queue.
fn connect<S: Screen>(
    session: &mut Session<S>,
    role: Option<ShellRole>,
) -> (Connection, EventQueue<Told>) {
    let (client, server) = UnixStream::pair().expect("a socket pair");
    match role {
        Some(role) => session.insert_shell_client(
            server,
            HandedRole::of(role).expect("a role the compositor hands"),
            None,
        ),
        None => session.insert_client(server),
    }
    .expect("the client served");
    let connection = Connection::from_socket(client).expect("a connection");
    let queue = connection.new_event_queue();
    (connection, queue)
}

/// Waits for a frame drawn after everything so far, by `surface`'s frame
/// callback.
pub(crate) fn drawn<S: Screen>(world: &mut World<S>, surface: &wl_surface::WlSurface) {
    let frames = world.told.done.len();
    let _frame = surface.frame(&world.handle(), ());
    surface.commit();
    world.until(|told| told.done.len() > frames, "a frame drawn");
}

/// The frames the session drew or found unchanged so far, on every head:
/// what grows once a frame passed, whether or not it answered a callback.
pub(crate) fn frames<S: Screen>(session: &Session<S>) -> u64 {
    session.statistics().drawn() + session.statistics().unchanged()
}

/// Waits for a frame after everything so far, asked for by a frame
/// callback of `surface` and its commit: drawn or found unchanged, whether
/// or not a person sees `surface` and the frame answers it.
pub(crate) fn passed<S: Screen>(world: &mut World<S>, surface: &wl_surface::WlSurface) {
    let since = frames(&world.session);
    let _frame = surface.frame(&world.handle(), ());
    surface.commit();
    world.until_session(|session| frames(session) > since, "a frame passed");
}

/// The client shows `window` again after it hid it: the first commit
/// without a buffer, the configure answered, then a buffer of `width` x
/// `height`, every pixel `pixel`.
pub(crate) fn shown_again<S: Screen>(
    world: &mut World<S>,
    window: &Window,
    width: i32,
    height: i32,
    pixel: u32,
) {
    world.told.configure = None;
    window.surface.commit();
    world.until(
        |told| told.configure.is_some(),
        "the configure of the window shown again",
    );
    let serial = world.told.configure.take().expect("a configure");
    window.xdg_surface.ack_configure(serial);
    world.show(&window.surface, width, height, pixel);
}

/// The client hides `window`: no buffer.
pub(crate) fn hidden<S: Screen>(world: &mut World<S>, window: &Window) {
    window.surface.attach(None, 0, 0);
    window.surface.commit();
    world.pump();
}

/// The place of the window of `window`.
pub(crate) fn location<S: Screen>(world: &World<S>, window: &Window) -> Option<(i32, i32)> {
    surface_location(world, &window.surface)
}

/// The place of the window whose surface is `surface`.
pub(crate) fn surface_location<S: Screen>(
    world: &World<S>,
    surface: &wl_surface::WlSurface,
) -> Option<(i32, i32)> {
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|held| held.toplevel.wl_surface().id().protocol_id() == id(surface))
        .and_then(|held| held.location)
        .map(|at| (at.x, at.y))
}

/// The lines `guest` heard since the last call, taken, its connection
/// pumped first.
pub(crate) fn heard_by<S: Screen>(world: &mut World<S>, guest: &mut Guest) -> Vec<String> {
    world.as_guest(guest, |world| {
        world.pump();
        world.told.take_heard()
    })
}

/// The lines of the shell's protocol `guest` heard since it was last
/// asked, `shell ` taken off, its connection pumped twice first: once for
/// what it asked, once for what that told.
pub(crate) fn told_shell<S: Screen>(world: &mut World<S>, guest: &mut Guest) -> Vec<String> {
    world.as_guest(guest, |world| {
        world.pump();
        world.pump();
        world
            .told
            .take_heard()
            .into_iter()
            .filter_map(|line| line.strip_prefix("shell ").map(str::to_owned))
            .collect()
    })
}

/// `xdg_toplevel.state.fullscreen`.
pub(crate) const FULLSCREEN: u32 = 2;

/// The states of a toplevel configure, as numbers.
pub(crate) fn states_of(bytes: &[u8]) -> Vec<u32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|state| u32::from_ne_bytes(*state))
        .collect()
}

/// The last toplevel configure's size, and whether it says full screen.
pub(crate) fn last_configure<S: Screen>(world: &World<S>) -> (i32, i32, bool) {
    let (width, height, said) = world.told.toplevel.last().expect("a configure");
    (*width, *height, states_of(said).contains(&FULLSCREEN))
}

/// A surface's protocol id, as the lines heard name it.
pub(crate) fn id(surface: &wl_surface::WlSurface) -> u32 {
    surface.id().protocol_id()
}

impl Dispatch<wl_registry::WlRegistry, ()> for Told {
    fn event(
        told: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        (): &(),
        _connection: &Connection,
        handle: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::GlobalRemove { name } = event {
            told.globals.retain(|(held, _, _)| *held != name);
            return;
        }
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            if interface == "wl_output"
                && !told.globals.iter().any(|(_, held, _)| *held == interface)
            {
                registry.bind::<wl_output::WlOutput, (), Self>(name, version, handle, ());
            }
            if !told.globals.iter().any(|(held, _, _)| *held == name) {
                told.globals.push((name, interface, version));
            }
        }
    }
}

impl Dispatch<wl_output::WlOutput, ()> for Told {
    fn event(
        told: &mut Self,
        _output: &wl_output::WlOutput,
        event: wl_output::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_output::Event::Mode {
            width,
            height,
            refresh,
            ..
        } = event
        {
            told.mode = Some((width, height, refresh));
        }
    }
}

impl Dispatch<wl_surface::WlSurface, ()> for Told {
    fn event(
        told: &mut Self,
        surface: &wl_surface::WlSurface,
        event: wl_surface::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            wl_surface::Event::Enter { output } => {
                format!("enter {} {}", id(surface), output.id().protocol_id())
            }
            wl_surface::Event::Leave { output } => {
                format!("leave {} {}", id(surface), output.id().protocol_id())
            }
            wl_surface::Event::PreferredBufferScale { factor } => {
                format!("buffer scale {} {factor}", id(surface))
            }
            other => format!("{other:?}"),
        };
        told.surfaces.push(line);
    }
}

impl Dispatch<xdg_wm_base::XdgWmBase, ()> for Told {
    fn event(
        told: &mut Self,
        wm_base: &xdg_wm_base::XdgWmBase,
        event: xdg_wm_base::Event,
        (): &(),
        connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let xdg_wm_base::Event::Ping { serial } = event;
        told.pings.push((wm_base.clone(), serial));
        if !told.silent {
            wm_base.pong(serial);
            // Sent at once, as a client's loop sends what its handlers
            // asked before it waits again: a guest the test does not turn
            // again would otherwise hold its answer until the session's
            // stepped clock reached the bound, and be taken for hung.
            if connection.flush().is_err() {
                // The compositor ended the client: the test asks why.
                told.ended = true;
            }
        }
    }
}

impl Dispatch<xdg_surface::XdgSurface, ()> for Told {
    fn event(
        told: &mut Self,
        _surface: &xdg_surface::XdgSurface,
        event: xdg_surface::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let xdg_surface::Event::Configure { serial } = event;
        told.configure = Some(serial);
    }
}

impl Dispatch<xdg_toplevel::XdgToplevel, ()> for Told {
    fn event(
        told: &mut Self,
        toplevel: &xdg_toplevel::XdgToplevel,
        event: xdg_toplevel::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        match event {
            xdg_toplevel::Event::Configure {
                width,
                height,
                states,
            } => {
                // `xdg_toplevel.state.activated`, 4, as a native-endian
                // array of 32-bit numbers.
                let activated = states
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .any(|state| *state == 4_u32.to_ne_bytes());
                told.activated
                    .push((toplevel.id().protocol_id(), activated));
                told.toplevel.push((width, height, states));
                told.sessions.push("configure".to_owned());
            }
            xdg_toplevel::Event::ConfigureBounds { width, height } => {
                told.bounds = Some((width, height));
            }
            xdg_toplevel::Event::Close => told.closed += 1,
            xdg_toplevel::Event::WmCapabilities { capabilities } => {
                told.capabilities = capabilities
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|capability| u32::from_ne_bytes(*capability))
                    .collect();
            }
        }
    }
}

impl Dispatch<wl_callback::WlCallback, ()> for Told {
    fn event(
        told: &mut Self,
        _callback: &wl_callback::WlCallback,
        event: wl_callback::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { callback_data } = event {
            told.done.push(callback_data);
        }
    }
}

/// A round trip a client asks (`wl_display.sync`), as GTK asks one before
/// it repeats a key held: its answer is heard as the line `round trip
/// answered`, in its place among the keyboard's and the pointer's lines.
pub(crate) struct RoundTrip;

impl Dispatch<wl_callback::WlCallback, RoundTrip> for Told {
    fn event(
        told: &mut Self,
        _callback: &wl_callback::WlCallback,
        event: wl_callback::Event,
        _round_trip: &RoundTrip,
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { .. } = event {
            told.heard.push("round trip answered".to_owned());
        }
    }
}

impl Dispatch<wl_buffer::WlBuffer, ()> for Told {
    fn event(
        told: &mut Self,
        _buffer: &wl_buffer::WlBuffer,
        event: wl_buffer::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if matches!(event, wl_buffer::Event::Release) {
            told.released += 1;
        }
    }
}

impl Dispatch<xdg_popup::XdgPopup, ()> for Told {
    fn event(
        told: &mut Self,
        _popup: &xdg_popup::XdgPopup,
        event: xdg_popup::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        match event {
            xdg_popup::Event::PopupDone => told.popups_done += 1,
            xdg_popup::Event::Configure {
                x,
                y,
                width,
                height,
            } => told.placed = Some((x, y, width, height)),
            xdg_popup::Event::Repositioned { .. } => {}
        }
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for Told {
    fn event(
        told: &mut Self,
        _seat: &wl_seat::WlSeat,
        event: wl_seat::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_seat::Event::Capabilities {
            capabilities: WEnum::Value(capabilities),
        } = event
        {
            told.heard
                .push(format!("capabilities {}", capabilities.bits()));
        }
    }
}

impl Dispatch<wl_keyboard::WlKeyboard, ()> for Told {
    fn event(
        told: &mut Self,
        _keyboard: &wl_keyboard::WlKeyboard,
        event: wl_keyboard::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            wl_keyboard::Event::Keymap { fd, size, .. } => {
                let mut text = vec![0; usize::try_from(size).expect("a size")];
                std::fs::File::from(fd)
                    .read_exact_at(&mut text, 0)
                    .expect("the keymap read");
                told.keymap = Some(String::from_utf8_lossy(&text).into_owned());
                format!("keymap {size}")
            }
            wl_keyboard::Event::Enter { surface, keys, .. } => {
                let keys: Vec<u32> = keys
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|key| u32::from_ne_bytes(*key))
                    .collect();
                format!("keyboard enter {} {keys:?}", id(&surface))
            }
            wl_keyboard::Event::Leave { surface, .. } => {
                format!("keyboard leave {}", id(&surface))
            }
            wl_keyboard::Event::Key {
                serial,
                key,
                state: WEnum::Value(wl_keyboard::KeyState::Repeated),
                ..
            } => format!("key {key} repeated {serial}"),
            wl_keyboard::Event::Key {
                serial, key, state, ..
            } => {
                let pressed = state == WEnum::Value(wl_keyboard::KeyState::Pressed);
                if pressed {
                    told.pressed = Some(serial);
                } else {
                    told.key_released = Some(serial);
                }
                format!("key {key} {}", if pressed { "pressed" } else { "released" })
            }
            wl_keyboard::Event::Modifiers {
                serial,
                mods_depressed,
                mods_latched,
                mods_locked,
                group,
            } => {
                told.modifiers = Some(serial);
                format!("modifiers {mods_depressed} {mods_latched} {mods_locked} {group}")
            }
            wl_keyboard::Event::RepeatInfo { rate, delay } => format!("repeat {rate} {delay}"),
            _ => return,
        };
        told.heard.push(line);
    }
}

impl Dispatch<wl_pointer::WlPointer, ()> for Told {
    fn event(
        told: &mut Self,
        _pointer: &wl_pointer::WlPointer,
        event: wl_pointer::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            wl_pointer::Event::Enter {
                serial,
                surface,
                surface_x,
                surface_y,
            } => {
                told.entered = Some(serial);
                format!("pointer enter {} {surface_x} {surface_y}", id(&surface))
            }
            wl_pointer::Event::Leave { surface, .. } => format!("pointer leave {}", id(&surface)),
            wl_pointer::Event::Motion {
                surface_x,
                surface_y,
                ..
            } => format!("motion {surface_x} {surface_y}"),
            wl_pointer::Event::Button {
                serial,
                button,
                state,
                ..
            } => {
                let pressed = state == WEnum::Value(wl_pointer::ButtonState::Pressed);
                if pressed {
                    told.pressed = Some(serial);
                }
                format!(
                    "button {button} {}",
                    if pressed { "pressed" } else { "released" }
                )
            }
            wl_pointer::Event::Axis { axis, value, .. } => format!("axis {axis:?} {value}"),
            wl_pointer::Event::AxisSource { axis_source } => format!("source {axis_source:?}"),
            wl_pointer::Event::AxisStop { axis, .. } => format!("stop {axis:?}"),
            wl_pointer::Event::AxisValue120 { axis, value120 } => {
                format!("value120 {axis:?} {value120}")
            }
            wl_pointer::Event::AxisRelativeDirection { axis, direction } => {
                format!("direction {axis:?} {direction:?}")
            }
            wl_pointer::Event::Frame => String::from("frame"),
            _ => return,
        };
        told.heard.push(line);
    }
}

impl Dispatch<wl_touch::WlTouch, ()> for Told {
    fn event(
        told: &mut Self,
        _touch: &wl_touch::WlTouch,
        event: wl_touch::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            wl_touch::Event::Down {
                serial,
                surface,
                id: point,
                x,
                y,
                ..
            } => {
                told.pressed = Some(serial);
                format!("touch down {point} {} {x} {y}", id(&surface))
            }
            wl_touch::Event::Motion {
                id: point, x, y, ..
            } => {
                format!("touch motion {point} {x} {y}")
            }
            wl_touch::Event::Up { id: point, .. } => format!("touch up {point}"),
            wl_touch::Event::Frame => String::from("touch frame"),
            wl_touch::Event::Cancel => String::from("touch cancel"),
            _ => return,
        };
        told.heard.push(line);
    }
}

delegate_noop!(Told: zwp_tablet_manager_v2::ZwpTabletManagerV2);

impl Dispatch<zwp_tablet_seat_v2::ZwpTabletSeatV2, ()> for Told {
    fn event(
        told: &mut Self,
        _seat: &zwp_tablet_seat_v2::ZwpTabletSeatV2,
        event: zwp_tablet_seat_v2::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        told.heard.push(String::from(match event {
            zwp_tablet_seat_v2::Event::TabletAdded { .. } => "tablet added",
            zwp_tablet_seat_v2::Event::ToolAdded { .. } => "tool added",
            zwp_tablet_seat_v2::Event::PadAdded { .. } => "pad added",
        }));
    }

    wayland_client::event_created_child!(Told, zwp_tablet_seat_v2::ZwpTabletSeatV2, [
        zwp_tablet_seat_v2::EVENT_TABLET_ADDED_OPCODE => (zwp_tablet_v2::ZwpTabletV2, ()),
        zwp_tablet_seat_v2::EVENT_TOOL_ADDED_OPCODE => (zwp_tablet_tool_v2::ZwpTabletToolV2, ()),
        zwp_tablet_seat_v2::EVENT_PAD_ADDED_OPCODE => (zwp_tablet_pad_v2::ZwpTabletPadV2, ()),
    ]);
}

impl Dispatch<zwp_tablet_v2::ZwpTabletV2, ()> for Told {
    fn event(
        told: &mut Self,
        _tablet: &zwp_tablet_v2::ZwpTabletV2,
        event: zwp_tablet_v2::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            zwp_tablet_v2::Event::Id { vid, pid } => format!("tablet id {vid:04x}:{pid:04x}"),
            zwp_tablet_v2::Event::Done => String::from("tablet done"),
            zwp_tablet_v2::Event::Removed => String::from("tablet removed"),
            _ => return,
        };
        told.heard.push(line);
    }
}

impl Dispatch<zwp_tablet_tool_v2::ZwpTabletToolV2, ()> for Told {
    fn event(
        told: &mut Self,
        tool: &zwp_tablet_tool_v2::ZwpTabletToolV2,
        event: zwp_tablet_tool_v2::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            zwp_tablet_tool_v2::Event::Done => String::from("tool done"),
            zwp_tablet_tool_v2::Event::Removed => String::from("tool removed"),
            zwp_tablet_tool_v2::Event::ProximityIn {
                serial, surface, ..
            } => {
                // No image of the tool's own as it comes, as GTK sets
                // none for a pen: the compositor takes it and shows its
                // pointer.
                tool.set_cursor(serial, None, 0, 0);
                format!("tool in {}", id(&surface))
            }
            zwp_tablet_tool_v2::Event::ProximityOut => String::from("tool out"),
            zwp_tablet_tool_v2::Event::Down { serial } => {
                told.pressed = Some(serial);
                String::from("tool down")
            }
            zwp_tablet_tool_v2::Event::Up => String::from("tool up"),
            zwp_tablet_tool_v2::Event::Motion { x, y } => format!("tool motion {x} {y}"),
            zwp_tablet_tool_v2::Event::Pressure { pressure } => format!("tool pressure {pressure}"),
            zwp_tablet_tool_v2::Event::Tilt { tilt_x, tilt_y } => {
                format!("tool tilt {tilt_x} {tilt_y}")
            }
            zwp_tablet_tool_v2::Event::Wheel { degrees, clicks } => {
                format!("tool wheel {degrees} {clicks}")
            }
            zwp_tablet_tool_v2::Event::Button {
                serial,
                button,
                state,
            } => {
                let pressed = state == WEnum::Value(zwp_tablet_tool_v2::ButtonState::Pressed);
                if pressed {
                    told.pressed = Some(serial);
                }
                format!("tool button {button} {pressed}")
            }
            zwp_tablet_tool_v2::Event::Frame { .. } => String::from("tool frame"),
            _ => return,
        };
        told.heard.push(line);
    }
}

impl Dispatch<zwp_tablet_pad_v2::ZwpTabletPadV2, ()> for Told {
    fn event(
        told: &mut Self,
        _pad: &zwp_tablet_pad_v2::ZwpTabletPadV2,
        event: zwp_tablet_pad_v2::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            zwp_tablet_pad_v2::Event::Done => String::from("pad done"),
            zwp_tablet_pad_v2::Event::Enter { surface, .. } => {
                format!("pad enter {}", id(&surface))
            }
            zwp_tablet_pad_v2::Event::Leave { .. } => String::from("pad leave"),
            zwp_tablet_pad_v2::Event::Button { button, state, .. } => format!(
                "pad button {button} {}",
                state == WEnum::Value(zwp_tablet_pad_v2::ButtonState::Pressed)
            ),
            zwp_tablet_pad_v2::Event::Removed => String::from("pad removed"),
            _ => return,
        };
        told.heard.push(line);
    }

    wayland_client::event_created_child!(Told, zwp_tablet_pad_v2::ZwpTabletPadV2, [
        zwp_tablet_pad_v2::EVENT_GROUP_OPCODE => (zwp_tablet_pad_group_v2::ZwpTabletPadGroupV2, ()),
    ]);
}

impl Dispatch<zwp_tablet_pad_group_v2::ZwpTabletPadGroupV2, ()> for Told {
    fn event(
        told: &mut Self,
        _group: &zwp_tablet_pad_group_v2::ZwpTabletPadGroupV2,
        event: zwp_tablet_pad_group_v2::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            zwp_tablet_pad_group_v2::Event::ModeSwitch { mode, .. } => format!("group mode {mode}"),
            zwp_tablet_pad_group_v2::Event::Modes { modes } => format!("group modes {modes}"),
            _ => return,
        };
        told.heard.push(line);
    }

    wayland_client::event_created_child!(Told, zwp_tablet_pad_group_v2::ZwpTabletPadGroupV2, [
        zwp_tablet_pad_group_v2::EVENT_RING_OPCODE => (zwp_tablet_pad_ring_v2::ZwpTabletPadRingV2, ()),
        zwp_tablet_pad_group_v2::EVENT_STRIP_OPCODE => (zwp_tablet_pad_strip_v2::ZwpTabletPadStripV2, ()),
        zwp_tablet_pad_group_v2::EVENT_DIAL_OPCODE => (zwp_tablet_pad_dial_v2::ZwpTabletPadDialV2, ()),
    ]);
}

impl Dispatch<zwp_tablet_pad_ring_v2::ZwpTabletPadRingV2, ()> for Told {
    fn event(
        told: &mut Self,
        _ring: &zwp_tablet_pad_ring_v2::ZwpTabletPadRingV2,
        event: zwp_tablet_pad_ring_v2::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let zwp_tablet_pad_ring_v2::Event::Angle { degrees } = event {
            told.heard.push(format!("ring angle {degrees}"));
        }
    }
}

impl Dispatch<zwp_tablet_pad_strip_v2::ZwpTabletPadStripV2, ()> for Told {
    fn event(
        told: &mut Self,
        _strip: &zwp_tablet_pad_strip_v2::ZwpTabletPadStripV2,
        event: zwp_tablet_pad_strip_v2::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let zwp_tablet_pad_strip_v2::Event::Position { position } = event {
            told.heard.push(format!("strip position {position}"));
        }
    }
}

impl Dispatch<zwp_tablet_pad_dial_v2::ZwpTabletPadDialV2, ()> for Told {
    fn event(
        told: &mut Self,
        _dial: &zwp_tablet_pad_dial_v2::ZwpTabletPadDialV2,
        event: zwp_tablet_pad_dial_v2::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let zwp_tablet_pad_dial_v2::Event::Delta { value120 } = event {
            told.heard.push(format!("dial delta {value120}"));
        }
    }
}

delegate_noop!(Told: ignore wl_compositor::WlCompositor);
delegate_noop!(Told: wl_region::WlRegion);
delegate_noop!(Told: xdg_positioner::XdgPositioner);
delegate_noop!(Told: ignore wl_shm::WlShm);
delegate_noop!(Told: ignore wl_shm_pool::WlShmPool);
delegate_noop!(Told: wl_subcompositor::WlSubcompositor);
delegate_noop!(Told: wl_subsurface::WlSubsurface);

/// The background as the screen holds it, RGBA: `#241f31`, the colour the
/// compositor draws it in ([`atomos_palette::BACKGROUND`]), opaque.
pub(crate) fn background() -> [u8; 4] {
    let [red, green, blue] = atomos_palette::BACKGROUND;
    [red, green, blue, u8::MAX]
}

/// Whether two pixels differ by at most one in every channel.
pub(crate) fn near(one: [u8; 4], other: [u8; 4]) -> bool {
    one.iter().zip(other).all(|(a, b)| a.abs_diff(b) <= 1)
}

delegate_noop!(Told: zwp_text_input_manager_v3::ZwpTextInputManagerV3);
delegate_noop!(Told: xdg_toplevel_tag_manager_v1::XdgToplevelTagManagerV1);
delegate_noop!(Told: xdg_wm_dialog_v1::XdgWmDialogV1);
delegate_noop!(Told: xdg_dialog_v1::XdgDialogV1);
delegate_noop!(Told: xdg_session_manager_v1::XdgSessionManagerV1);

impl Dispatch<xdg_session_v1::XdgSessionV1, ()> for Told {
    fn event(
        told: &mut Self,
        _session: &xdg_session_v1::XdgSessionV1,
        event: xdg_session_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        told.sessions.push(match event {
            xdg_session_v1::Event::Created { session_id } => format!("created {session_id}"),
            xdg_session_v1::Event::Restored => "restored".to_owned(),
            xdg_session_v1::Event::Replaced => "replaced".to_owned(),
        });
    }
}

impl Dispatch<xdg_toplevel_session_v1::XdgToplevelSessionV1, ()> for Told {
    fn event(
        told: &mut Self,
        object: &xdg_toplevel_session_v1::XdgToplevelSessionV1,
        event: xdg_toplevel_session_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let xdg_toplevel_session_v1::Event::Restored = event;
        told.sessions
            .push(format!("window restored {}", object.id().protocol_id()));
    }
}
delegate_noop!(Told: atomos_keys_v1::AtomosKeysV1);

/// What a client that reads keys by `atomos_keys_v1` hears: a key as
/// `resolved <code> <keysym> <latin keysym> <modifiers> <consumed>
/// <handling> <text>`, the numbers in hexadecimal and the text quoted, and
/// the composition pending as `composing <text>`.
impl Dispatch<atomos_keyboard_v1::AtomosKeyboardV1, ()> for Told {
    fn event(
        told: &mut Self,
        _keyboard: &atomos_keyboard_v1::AtomosKeyboardV1,
        event: atomos_keyboard_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            atomos_keyboard_v1::Event::Key {
                key,
                keysym,
                latin_keysym,
                modifiers,
                consumed,
                handling,
                text,
            } => {
                let bits = |modifiers: WEnum<atomos_keyboard_v1::Modifier>| match modifiers {
                    WEnum::Value(modifiers) => modifiers.bits(),
                    WEnum::Unknown(bits) => bits,
                };
                let handling = match handling {
                    WEnum::Value(atomos_keyboard_v1::Handling::Client) => "client",
                    WEnum::Value(atomos_keyboard_v1::Handling::Composer) => "composer",
                    _ => "unknown",
                };
                format!(
                    "resolved {key} {keysym:#x} {latin_keysym:#x} {:#x} {:#x} {handling} {text:?}",
                    bits(modifiers),
                    bits(consumed)
                )
            }
            atomos_keyboard_v1::Event::Composing { text } => format!("composing {text:?}"),
        };
        told.heard.push(line);
    }
}

impl Dispatch<zwp_text_input_v3::ZwpTextInputV3, ()> for Told {
    fn event(
        told: &mut Self,
        _input: &zwp_text_input_v3::ZwpTextInputV3,
        event: zwp_text_input_v3::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            zwp_text_input_v3::Event::Enter { surface } => format!("text enter {}", id(&surface)),
            zwp_text_input_v3::Event::Leave { surface } => format!("text leave {}", id(&surface)),
            // Text the compositor never sends: heard whole, should it come.
            other => format!("text {other:?}"),
        };
        told.heard.push(line);
    }
}

/// Where the pointer's image is drawn on the primary output, in its
/// pixels, where it shows one.
pub(crate) fn cursor_drawn(
    desktop: &atomos_compositor::desktop::Desktop,
) -> Option<atomos_graphics::Rect> {
    let view = View::of(&desktop.primary_output()?.state());
    paint::cursor(desktop, &view).map(|element| element.destination)
}

/// Whether `rect` covers the pixel at `x`, `y`.
pub(crate) fn covers(rect: atomos_graphics::Rect, x: i32, y: i32) -> bool {
    let reaches = |start: i32, length: u32, at: i32| {
        at >= start && i64::from(at) < i64::from(start) + i64::from(length)
    };
    reaches(rect.x, rect.width, x) && reaches(rect.y, rect.height, y)
}

/// `length` logical pixels at a scale of `value` 120ths, in pixels,
/// rounded to the nearest: `wp_fractional_scale_v1`'s "the surface size by
/// the intended scale and rounding", the oracle of what a scale maps.
pub(crate) fn at_scale(length: i32, value: u32) -> i32 {
    let product = i64::from(length) * i64::from(value);
    i32::try_from((product * 2 + 120).div_euclid(240)).expect("a length")
}

/// The keyboard's lines `world`'s client heard since the last call: the
/// keys alone.
pub(crate) fn keys<S: Screen>(world: &mut World<S>) -> Vec<String> {
    world.pump();
    world
        .told
        .take_heard()
        .into_iter()
        .filter(|line| line.starts_with("key "))
        .collect()
}

/// `codes` pressed in order and let go in the other.
pub(crate) fn pressed_together<S: Screen>(world: &mut World<S>, codes: &[u32]) {
    for code in codes {
        world.key(*code, true);
    }
    for code in codes.iter().rev() {
        world.key(*code, false);
    }
}

/// Each of `codes` pressed and let go, as the client hears them.
pub(crate) fn heard(codes: &[u32]) -> Vec<String> {
    codes
        .iter()
        .map(|code| format!("key {code} pressed"))
        .chain(
            codes
                .iter()
                .rev()
                .map(|code| format!("key {code} released")),
        )
        .collect()
}

/// The interfaces of the globals `told` was shown, sorted.
pub(crate) fn interfaces(told: &Told) -> Vec<String> {
    let mut seen: Vec<String> = told
        .globals
        .iter()
        .map(|(_, interface, _)| interface.clone())
        .collect();
    seen.sort();
    seen
}
