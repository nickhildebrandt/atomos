// SPDX-License-Identifier: GPL-3.0-or-later

//! One compositor session: the Wayland display, the desktop on it, one
//! output's frame clock and the screen it draws on, turned by an event
//! loop -- the part of Mutter's `MetaContext`, `ClutterStage` and
//! `MetaStageView` that runs a frame.
//!
//! A turn of the loop waits for a client, a page flip or the next
//! deadline; then frames whose presentation has come are presented (their
//! frame callbacks answered with that time, the clock told), and a frame is
//! dispatched where the clock asks for one. A frame with nothing new to
//! draw draws nothing -- nothing changed, or nothing the output shows
//! ([`Rendered::Unchanged`]): its frame callbacks are answered at the
//! vertical blank it was for, so that a client asking for frames is paced
//! by the display and the GPU stays idle (desktop-quality FL-5). Each
//! frame is counted ([`crate::statistics`]).
//!
//! Input reaches the session as [`Event`]s: from the seat's devices,
//! read through libinput on a session logind controls ([`Seat`]), or from
//! a test. The devices are read when their descriptor says so, and after
//! each call that queues events of the reader's own ([`Devices`](crate::input::Devices)).
//!
//! While logind has another session in front, the screen draws nothing,
//! the devices are given back -- what was held is let go and handed on
//! first -- and the clients with the keyboard and the pointer are told they
//! left. A session started away from the front is away from its first
//! turn. A frame the screen refuses because logind took its device before
//! it said the session left is dropped, not an end: it is answered when
//! the session is in front again. Back, the monitors are read again -- one
//! plugged while away was not the session's to probe --, the devices are
//! taken again, the focus is given again where it belongs, and the whole
//! screen is drawn anew. A logind that left the bus ends the session: it can follow its
//! seat no more. Where logind accepted a switch of the virtual terminal and
//! has not said within [`SWITCH_WAIT_US`] that the session left, it is
//! asked whether it still has the session in front, and the session follows
//! its answer: logind keeps one session of a seat active, so no two
//! sessions draw believing they are shown.
//!
//! A kiosk's session ([`Session::set_kiosk`]) serves one client at a time,
//! the program it shows, which its own unit starts and starts again: a
//! connection made while that client is connected is closed at once, and
//! once it left the next is served. It says when the program connects,
//! when it leaves, and when its first frame is shown after each
//! connection; and it blanks every monitor after a time without input
//! where it is told to, the input that wakes them reaching nobody
//! ([`crate::kiosk::Blanking`]). A monitor plugged while they are blank
//! stays blank until input wakes them all.
//!
//! A greeter's session ([`Session::set_greeter`]) serves the greeter
//! alone -- the login screen, a unit of its own whose processes alone the
//! grant gives the greeter's role (`shell::grant`) -- and closes every
//! other connection before a byte of it is read; it keeps the virtual
//! terminals' keys alone. It ends with the login screen's unit, which its
//! own is bound to, and the login screen's with it: the service manager
//! stops either with the other.
//!
//! A desktop's session that grants the lock role locks itself -- on
//! logind's `Lock`, before the machine sleeps and on Super+L -- and holds
//! sleep up until a frame of the lock was presented on every monitor
//! (`session::locking`).

mod attributed;
mod captures;
mod devices;
mod first_frames;
mod first_presentation;
mod heads;
mod keys_counted;
mod lock_heard;
mod locking;
mod observation;
mod questions;
mod scanout;
mod screen;
mod seat;
mod serving;
mod switches;
mod timing;

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_graphics::{Readbacks, Ticket};
use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::compositor::{
    BOUND, CLIENT_PID, COMPOSITOR_CLIENT_DISCONNECTED, COMPOSITOR_CLIENT_HELD,
    COMPOSITOR_CONCEALED_LATE, COMPOSITOR_DAMAGE_DIFFERS, COMPOSITOR_FLIP_OVERDUE,
    COMPOSITOR_FRAME_DROPPED, COMPOSITOR_FRAME_FAULT, COMPOSITOR_HANDOVER_FRAME_LEFT,
    COMPOSITOR_INPUT_HELD_BACK, COMPOSITOR_KIOSK_CLIENT_REFUSED, COMPOSITOR_KIOSK_FIRST_FRAME,
    COMPOSITOR_KIOSK_PROGRAM_CONNECTED, COMPOSITOR_KIOSK_PROGRAM_LEFT,
    COMPOSITOR_LOGIND_ANSWERED_AGAIN, COMPOSITOR_LOGIND_UNANSWERED, COMPOSITOR_MONITORS_LAID_OUT,
    COMPOSITOR_SANDBOX_SOCKET_LOST, COMPOSITOR_SCREEN_FAILURE, COMPOSITOR_SCREEN_NOT_OFF,
    COMPOSITOR_SCREEN_OFF, COMPOSITOR_SCREEN_ON, COMPOSITOR_SESSION_IN_FRONT, COMPOSITOR_STOPPING,
    COMPOSITOR_SWITCH_LEFT_UNSAID, COMPOSITOR_SWITCH_NOT_DONE, COMPOSITOR_WINDOW_FIRST_PRESENTED,
};
use atomos_journal::{Journal, Priority, Said};
use atomos_wayland::access::{Access, ClientAccess, SandboxIdentity};
use atomos_wayland::clients::machine::Machine;
use atomos_wayland::clients::{self, Clients, Unserved};
use atomos_wayland::geometry::{Logical, Rectangle};
use atomos_wayland::presentation::{Presented, Refresh};
use atomos_wayland::seat::KeymapFile;
use atomos_wayland::security_context::ContextListenerSource;
use atomos_wayland::socket::Accepted;
use atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback::Kind;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_callback::WlCallback;
use atomos_wayland_server::ClientId;
use atomos_wayland_server::{Display, Resource as _};

use self::first_presentation::FirstPresentation;
use self::scanout::Feedback;
use crate::attribution::{Outcome, Summary};
use crate::capture::Flash;
use crate::compose::Check;
use crate::cursor;
use crate::desktop::{Before, Desktop, FrameTime, PresentationTime};
use crate::firmware_logo::{self, Logo};
use crate::frame_clock::{FrameClock, Presentation, Target};
use crate::frame_record::{self, Detail, Drawn, FrameRecord, Record, Shown};
use crate::input::bindings::Keys;
use crate::input::gate::{self, Gate};
use crate::input::keyboard::{Keyboard, Leds};
use crate::input::{self, Event, Input, Request, milliseconds};
use crate::kiosk::{Blanking, Heard, Kiosk};
use crate::kms;
use crate::kms::scanout::Choice;
use crate::lock_record;
use crate::logind::{self, Change, Logind, Pausing};
use crate::observation::Observation;
use crate::paint::View;
use crate::questions::{Cancel, Questions};
use crate::restoration::keeper::Keeper;
use crate::screen_lock::Cause;
use crate::shell;
use crate::shell::grant::Served;
use crate::statistics::{Statistics, is_late};
use crate::time::callback_time;
use first_frames::FirstShown;
use heads::{laid_out, screen_space};
use switches::{Diagnosed, Switched};

pub use captures::watch_read_backs;
pub use keys_counted::KeysCounted;
pub use observation::{observe_where_declared, watch_observation};
pub use questions::watch_questions;
pub use screen::{Drawing, FLIP_OVERDUE_US, Flip, Head, Rendered, Screen};
pub use seat::Seat;
pub use serving::{
    STOPPING, event_loop, listen, listen_on_sandboxes, serve, serve_clients, signals, turn,
    wait_of, watch_seat,
};

/// Where the session is, as the compositor's unit told it: by systemd's
/// own interface for the unit's runtime directory and by the compositor's
/// command line for the bus, never by the session's variables, which PAM
/// sets last of all to the person's runtime directory under `/run/user` --
/// hidden inside the unit's confinement -- and to the bus's socket in it.
/// What the compositor binds its socket in, serves its interfaces on, and
/// tells each component as `XDG_RUNTIME_DIR` and
/// `DBUS_SESSION_BUS_ADDRESS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLocations {
    /// The runtime directory systemd made for the compositor's unit, as it
    /// names it in `$RUNTIME_DIRECTORY` (`RuntimeDirectory=`).
    pub runtime_directory: PathBuf,
    /// The session bus's address, `--bus`; `None` where there is none.
    pub bus: Option<String>,
}

/// Why the session could not start or go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The Wayland display could not be made.
    #[error("the Wayland display could not be made")]
    Display(#[from] atomos_wayland_server::Unmade),
    /// The renderer failed.
    #[error(transparent)]
    Graphics(#[from] atomos_graphics::Error),
    /// The DRM device failed.
    #[error(transparent)]
    Kms(#[from] kms::Error),
    /// The event loop failed.
    #[error("the event loop failed")]
    Loop(#[from] atomos_event_loop::Error),
    /// A file descriptor could not be duplicated or read.
    #[error("the display's file descriptor failed")]
    Io(#[from] io::Error),
    /// The keymap's file could not be made.
    #[error("the keymap's file could not be made")]
    Keymap(#[source] io::Error),
    /// logind failed.
    #[error(transparent)]
    Logind(#[from] logind::Error),
    /// The seat's devices could not be read.
    #[error(transparent)]
    Devices(#[from] input::Error),
    /// The screen is another session's now: logind took its device before
    /// it said the session left the front.
    #[error("the screen is another session's now")]
    Away,
    /// The device refused the flip of a frame held for its blank that
    /// showed a client's buffer as it is ([`crate::kms::scanout`]): the
    /// frame was never shown, and its head is drawn again, composited.
    #[error("the device refused a client's buffer that a frame showed as it is")]
    ScanoutRefused,
    /// The monotonic clock, which every frame is timed by, did not read.
    #[error("the monotonic clock could not be read")]
    Clock(#[from] atomos_syscall_process::Errno),
    /// The clients could not be dispatched at all.
    #[error(transparent)]
    Clients(#[from] clients::Error),
}

/// A frame on its way to the screen, or a frame that drew nothing waiting
/// for the vertical blank it was for: the frame callbacks it answers, and
/// when, once known.
#[derive(Debug)]
struct Waiting {
    callbacks: Vec<WlCallback>,
    /// The presentation feedback of the surfaces the frame shows.
    feedback: Feedback,
    at_us: Option<i64>,
    /// The retrace counter of the flip that showed it, where a flip did:
    /// a time a flip said is the hardware's, not a prediction.
    sequence: Option<u64>,
    /// The vertical blank the frame clock aimed a drawn frame at, where it
    /// aimed at one.
    target_us: Option<i64>,
    /// The presentation predicted of a frame drawn, which its animations
    /// were drawn at ([`Desktop::set_frame_time`]); none where nothing was
    /// drawn.
    predicted_us: Option<i64>,
    /// When the frame was committed, in the session's time: its dispatch,
    /// and the time drawing it on the processor and committing it took --
    /// a mode set first, at its first frame, among it. A frame the screen
    /// holds for its blank counts as committed as it is handed over, not
    /// at its later commit: the hold is no drawing, and the frame clock
    /// must not learn it as such (D-44 (2)).
    committed_us: i64,
    /// When the update was ready for the display: its commit, and, once
    /// its flip said so, the end of its drawing on the GPU instead -- the
    /// frame clock's `kms_ready_time_us`, which it takes the later of and
    /// the commit's; nought for a frame not drawn. A frame held is ready as
    /// it is handed over, as with `committed_us`.
    ready_us: i64,
    /// Whether the session said the frame is overdue ([`FLIP_OVERDUE_US`]).
    overdue_said: bool,
    /// What it drew.
    drew: Drew,
    /// Whether a lock waited for this frame to be shown.
    locking: bool,
    /// Where a question of the protected dialog waited for this frame to be
    /// shown before it takes the keyboard, the number of its showing.
    prompting: Option<u64>,
    /// When the kiosk's program connected, where this frame is the first
    /// that shows it since.
    first_frame: Option<i64>,
    /// The applications' windows the frame draws, by their numbers, where
    /// the session is observed: the first frame of each is said as it is
    /// presented ([`Observation::presented`]).
    windows: Vec<u32>,
    /// Whether the frame set the display's mode before it was committed
    /// ([`Screen::take_mode_set`]): presented, and not measured.
    mode_set: bool,
    /// The applications' windows this frame is the first to show.
    first_shown: Vec<FirstPresentation>,
}

/// What a frame answers once it is presented: the frame callbacks and the
/// presentation feedback it takes, and the applications' windows whose
/// first frame callbacks are among them.
#[derive(Debug)]
struct Answered {
    callbacks: Vec<WlCallback>,
    feedback: Feedback,
    first_shown: Vec<FirstPresentation>,
    /// Whether the frame's latch applied a content update, which the next
    /// frame is to show.
    applied: bool,
}

/// What a frame drew, and of a frame drawn, what the frame record carries
/// to its presentation ([`crate::frame_record`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Drew {
    /// Nothing: it waits for the vertical blank it was for.
    Nothing,
    /// The session's content.
    Content(Drawn),
    /// The handover frame alone, covering all content: the one frame that
    /// may be left on the screen (decision 0294).
    HandoverAlone(Drawn),
}

impl Drew {
    /// Takes what the fences of the frame drawn said at its flip into its
    /// record: whether the GPU failed it, or when it finished -- no time
    /// where the fence says one before its drawing began, which is no GPU's
    /// end of it but the kernel's stub fence of a buffer the processor drew
    /// ([`Drawing`]). A frame that drew nothing has no record.
    fn fenced(&mut self, drawing: Drawing) {
        let (Self::Content(record) | Self::HandoverAlone(record)) = self else {
            return;
        };
        match drawing {
            Drawing::Failed(_) => record.failed = true,
            Drawing::Finished(at_us) => {
                record.fenced_us = Some(at_us).filter(|at_us| *at_us >= record.started_us);
            }
            Drawing::Unknown | Drawing::Unfinished => {}
        }
    }

    /// Says the record of the frame drawn in `frames` as one whose
    /// presentation is not reported ([`FrameRecord::unreported`]), and
    /// takes its detail from it: said once, it is never said again. A
    /// frame that drew nothing has no record.
    fn unreported(&mut self, frames: &mut FrameRecord) {
        let (Self::Content(record) | Self::HandoverAlone(record)) = self else {
            return;
        };
        frames.unreported(record);
        record.detail = None;
    }
}

/// The kiosk's program's connection: its client, what the display holds
/// of it -- which says once it left -- when it connected, and whether its
/// first frame was shown since.
#[derive(Debug)]
struct Connected {
    client: ClientId,
    access: Arc<ClientAccess>,
    since_us: i64,
    shown: bool,
}

/// A switch of the virtual terminal logind accepted, of which it has not
/// said yet that the session left the front: until when the session waits
/// for its word, and the logind it then asks ([`SWITCH_WAIT_US`]).
#[derive(Debug)]
struct Switching {
    until_us: i64,
    logind: Rc<RefCell<Logind>>,
    /// How many asks of logind it left unanswered since the switch: the
    /// fault is said at the first, and logind's answer after them.
    unanswered: u32,
}

/// One head as the session drives it: its frame clock, the frames on
/// their way to it, its area of the desktop, and whether it must draw anew.
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent facts of a head, no state machine: whether it draws anew, \
              showed a lock's frame, and drew and showed the handover frame alone -- a \
              frame drawn and one shown differ while a flip is pending"
)]
struct Driven {
    name: String,
    serial: u64,
    clock: FrameClock,
    waiting: VecDeque<Waiting>,
    /// Its area of the logical space, at its scale.
    view: View,
    dirty: bool,
    /// Whether it shows the lock: the frame it last presented that drew
    /// something was drawn while a lock waited for one, or one that drew
    /// nothing new was for it. The lock is told `locked`, and the session's
    /// own lock shown, once every head's does.
    lock_shown: bool,
    /// What was said of its frames' drawing.
    drawing: DrawingSaid,
    /// Whether the frame last drawn on it drew the handover frame alone,
    /// what [`Desktop::leaves_the_screen`] said as it was drawn -- `false`
    /// once another holder draws on the screen.
    drawn_alone: bool,
    /// Whether the frame last shown on it did: the frame last drawn, once
    /// shown. Only that frame may be left on the screen (decision 0294),
    /// known of the very frame there, not of the passage's state.
    shown_alone: bool,
    /// What became of its last frame: what an animation its next frame
    /// starts counts from ([`FrameTime`]).
    before: Before,
}

/// What a head's frames' drawing has had said of it: what they are timed
/// by, once, at its first frame shown, and a fault of a frame's drawing,
/// once until a frame is shown with no fault -- drawn whole, or one whose
/// fences say nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DrawingSaid {
    /// Nothing: no frame shown yet.
    Nothing,
    /// What its frames are timed by; the last frame had no fault.
    Timing,
    /// The last frame's fault, said.
    Fault,
}

/// One compositor session, drawing on a screen of type `S`.
#[derive(Debug)]
pub struct Session<S> {
    display: Display<Desktop>,
    /// The clients, each dispatched on its own (`atomos_wayland::clients`).
    clients: Clients,
    desktop: Desktop,
    input: Input,
    seat: Option<Seat>,
    heads: Vec<Driven>,
    screen: S,
    render_us: Option<i64>,
    statistics: Statistics,
    /// Each output's frames, drops and their causes.
    frames: FrameRecord,
    switched: Switched,
    /// The keys counted for a test, where it asked ([`Session::count_keys`]).
    counting: Option<keys_counted::Counting>,
    /// How much the session says: its diagnosis at debug.
    detail: atomos_journal::detail::Detail,
    /// The diagnosis's lines made and not said yet, made only at debug.
    diagnosed: Vec<Diagnosed>,
    said: Vec<Said>,
    /// The frames' records kept and not said yet: what an entry of the
    /// journal holds each.
    frame_records: Vec<String>,
    /// The attribution's summaries not said yet.
    attributed: Vec<Summary>,
    /// The clients disconnected for what they did since the last
    /// [`Session::say_said`], said with their fields.
    dropped: Vec<clients::Dropped>,
    /// The applications' windows' first presentations, said apart from the
    /// other lines ([`Session::take_presented`]).
    presented: Vec<String>,
    stopping: bool,
    /// When the session began giving the screen up, asked to stop: the
    /// handover frame conceals the content from then on, within
    /// [`STOP_BOUND_US`].
    stop_asked_us: Option<i64>,
    in_front: bool,
    leds: Leds,
    /// What a change of who takes the keyboard leaves behind: the events
    /// made before it and read after it, held back ([`input::gate`]).
    gate: Gate,
    /// The user the compositor runs as, the person's: a connection is a
    /// shell's component only where its process is this user's, in the
    /// component's unit in this user's session slice ([`shell::grant`]).
    uid: u32,
    /// The area of the last capture, whose flash the next frame starts.
    flashing: Option<Rectangle<Logical>>,
    /// The last capture's flash, while it shows.
    flash: Option<Flash>,
    /// When the last capture was taken.
    captured_us: Option<i64>,
    /// The renderer's read backs: every capture's pixels come through
    /// them.
    readbacks: Readbacks,
    /// The captures whose pixels the GPU has still to finish.
    capturing: BTreeMap<Ticket, captures::Pending>,
    /// A kiosk's blanking of the screen, where it blanks.
    blanking: Option<Blanking>,
    /// The kiosk's program's connection, while it is connected.
    kiosk_client: Option<Connected>,
    /// A switch logind accepted and has not said made yet, waited for.
    switching: Option<Switching>,
    /// What it serves, and so grants by unit: a desktop's shell's parts,
    /// or the greeter alone ([`Session::set_greeter`]).
    served: Served,
    /// What waits for every monitor's first frame ([`Session::once_shown`]).
    first_shown: Option<FirstShown>,
    /// The connection to the login daemon as the session's leader, while
    /// it attends to the session's questions ([`crate::questions`]).
    questions: Option<Questions>,
    /// The record of the windows' layouts in the person's state directory,
    /// where one was named ([`Session::keep_layouts_in`]).
    keeper: Option<Keeper>,
    /// The session's own lock, where it locks itself (`session::locking`).
    locking: Option<locking::Locking>,
    /// What the session knows of its lock beyond its policy: the tests'
    /// grant of the role, and whether it said it has none.
    lock_standing: locking::Standing,
    /// Who is woken at each change of the lock (`session::lock_heard`).
    lock_heard: lock_heard::LockHeard,
    /// What the session shows, told to the test agent, where the machine's
    /// test fitting declares the road ([`crate::observation`]).
    observation: Option<Observation>,
}

impl<S: Screen> Session<S> {
    /// A session drawing on `screen`, its heads laid side by side, the
    /// primary first, its keys read by `keyboard`, its input from `seat`'s
    /// devices where it has a seat: what they found when the seat was taken
    /// is read at once, and a session logind does not have in front starts
    /// away from it.
    ///
    /// # Errors
    ///
    /// When the Wayland display, the keymap's file, the clients' waker
    /// or the read backs' thread cannot be made, the clock cannot be read,
    /// or the seat's devices cannot be read.
    pub fn new(screen: S, keyboard: Keyboard, seat: Option<Seat>) -> Result<Self, Error> {
        Self::on_machine(screen, keyboard, seat, Machine::of_this_process())
    }

    /// A session as [`Self::new`] makes it, what the machine took of its
    /// clients' dispatches read from `machine`: this process's, its
    /// processors' times as its manager handed them
    /// ([`Machine::of_this_process_handed`]).
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    pub fn on_machine(
        mut screen: S,
        keyboard: Keyboard,
        seat: Option<Seat>,
        machine: Machine,
    ) -> Result<Self, Error> {
        let display = Display::<Desktop>::new(atomos_wayland::quota::IDS)?;
        let readbacks = Readbacks::new(screen.renderer())?;
        let shown = screen.heads();
        let (heads, outputs, untold) = laid_out(&shown);
        let renderer = frame_record::Renderer::of(screen.renderer().is_software());
        let frames = FrameRecord::new(&shown, renderer, screen.hardware(), screen.now_us()?);
        let keymap = KeymapFile::new(keyboard.keymap_text()).map_err(Error::Keymap)?;
        let typing = keyboard.typing();
        let mut desktop = Desktop::new(&display.handle(), outputs, keymap, typing, cursor::load());
        desktop.time_reads_by(screen.clock());
        let mut session = Self {
            display,
            clients: Clients::on_machine(machine)?,
            desktop,
            input: Input::new(keyboard),
            seat,
            heads,
            screen,
            render_us: None,
            statistics: Statistics::new(),
            frames,
            switched: Switched::default(),
            counting: None,
            detail: atomos_journal::detail::process(),
            diagnosed: Vec::new(),
            said: untold,
            frame_records: Vec::new(),
            attributed: Vec::new(),
            dropped: Vec::new(),
            presented: Vec::new(),
            stopping: false,
            stop_asked_us: None,
            in_front: true,
            leds: Leds::default(),
            gate: Gate::default(),
            uid: atomos_syscall::process::getuid().as_raw(),
            flashing: None,
            flash: None,
            captured_us: None,
            readbacks,
            capturing: BTreeMap::new(),
            blanking: None,
            kiosk_client: None,
            switching: None,
            served: Served::Desktop,
            first_shown: None,
            questions: None,
            keeper: None,
            locking: None,
            lock_standing: locking::Standing::default(),
            lock_heard: lock_heard::LockHeard::default(),
            observation: None,
        };
        session.take_seat(session.now_us()?)?;
        Ok(session)
    }

    /// Keeps the windows' layouts in `directory`, the person's state
    /// directory, from now on: each window is given back the layout kept
    /// there, and every layout that settles is written there, off the
    /// compositor's thread ([`crate::restoration`], decision 0361). Before
    /// the first client.
    pub fn keep_layouts_in(&mut self, directory: &Path) {
        let (record, keeper) = Keeper::open(directory);
        self.desktop.restore_from(record);
        self.keeper = Some(keeper);
    }

    /// How many records of the windows' layouts were written so far: none
    /// where they are kept in no file.
    pub fn layouts_written(&mut self) -> u64 {
        self.keeper.as_mut().map_or(0, Keeper::written)
    }

    /// Serves `zwp_linux_dmabuf_v1` with every format and modifier the
    /// screen's renderer imports ([`Desktop::serve_dmabuf`]): what a
    /// compositor serving clients does before its first client comes.
    /// Returns the line that says what is served.
    pub fn serve_dmabuf(&mut self) -> Said {
        let importer = self.screen.renderer().importer();
        self.desktop.serve_dmabuf(&self.display.handle(), importer)
    }

    /// Reads the devices the seat found when it was taken, which wait in
    /// its reader's queue; where logind does not have the session in front,
    /// the session starts away from it: nothing is drawn, and the devices
    /// are let go until logind says it is in front.
    fn take_seat(&mut self, now_us: i64) -> Result<(), Error> {
        let Some(seat) = &self.seat else {
            return Ok(());
        };
        let in_front = seat.logind.borrow().is_active();
        self.read_devices(now_us)?;
        if !in_front {
            self.leave_front(now_us)?;
            self.said.push(crate::journal::session_away(String::from(
                "the session starts away from the front",
            )));
        }
        Ok(())
    }

    /// The desktop.
    #[must_use]
    pub const fn desktop(&self) -> &Desktop {
        &self.desktop
    }

    /// The desktop, to change: what the shell's components ask of it.
    pub const fn desktop_mut(&mut self) -> &mut Desktop {
        &mut self.desktop
    }

    /// Input's state.
    #[must_use]
    pub const fn input_state(&self) -> &Input {
        &self.input
    }

    /// The primary head's frame clock.
    #[must_use]
    pub fn clock(&self) -> &FrameClock {
        &self.heads[0].clock
    }

    /// The frame clock of the head named `name`, where there is one.
    #[must_use]
    pub fn clock_of(&self, name: &str) -> Option<&FrameClock> {
        self.heads
            .iter()
            .find(|head| head.name == name)
            .map(|head| &head.clock)
    }

    /// The screen.
    pub const fn screen(&mut self) -> &mut S {
        &mut self.screen
    }

    /// Now on the screen's clock ([`Screen::now_us`]): the time every
    /// reading handed to the session is in.
    ///
    /// A test drives that time one of two ways: it moves a stepped clock it
    /// gave the screen and hands the session that clock's time, or it hands
    /// the session a deadline the turn is to have reached, ahead of the
    /// clock. A time of the real clock never goes into a session on a
    /// stepped one: it lies ahead of every presentation, so that each frame
    /// a turn asks for is presented within that same turn, and the turn
    /// draws on without end.
    ///
    /// # Errors
    ///
    /// Where the clock cannot be read.
    pub fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        self.screen.now_us()
    }

    /// How long the last frame drawn took to draw, GPU included, in
    /// microseconds.
    #[must_use]
    pub const fn render_us(&self) -> Option<i64> {
        self.render_us
    }

    /// The frame statistics since the session started.
    #[must_use]
    pub const fn statistics(&self) -> &Statistics {
        &self.statistics
    }

    /// Each output's frame record.
    #[must_use]
    pub const fn frame_record(&self) -> &FrameRecord {
        &self.frames
    }

    /// What each output's frame record said since the last call, taken:
    /// a window named by its application's id.
    pub fn take_records(&mut self) -> Vec<Record> {
        let desktop = &self.desktop;
        self.frames.take_records(|number| desktop.app_id_of(number))
    }

    /// Says to `journal` what each output's frame record said since the
    /// last call ([`Session::take_records`]).
    pub fn say_records(&mut self, journal: &mut dyn Journal) {
        for record in self.take_records() {
            record.say(journal);
        }
    }

    /// When the frame record next has something to do -- an output's rate to
    /// judge, its ten minutes' end, where it may say them --, which the loop's
    /// turn waits for beside the session's own work ([`Session::deadline`]).
    #[must_use]
    pub fn record_deadline(&self) -> Option<i64> {
        self.frames.deadline()
    }

    /// The session ends at `now_us`: each output's frames since its last
    /// record are said ([`Session::take_records`]).
    pub fn finish_record(&mut self, now_us: i64) {
        self.frames.finish(now_us);
    }

    /// Whether the session was asked to stop.
    #[must_use]
    pub const fn is_stopping(&self) -> bool {
        self.stopping
    }

    /// Asks the session to stop, as `who` did: it stops once it may
    /// ([`Session::may_stop`]).
    pub fn ask_to_stop(&mut self, who: &str) {
        self.stopping = true;
        self.said.push((
            Priority::Notice,
            &COMPOSITOR_STOPPING,
            format!("stopping, as {who} asked"),
        ));
    }

    /// Takes the screen from its last holder (decision 0269): the handover
    /// frame, showing the firmware's `logo` where there is one, is drawn on
    /// every head at once, and covers the content until a client draws
    /// where the compositor `awaits_a_client` of its own
    /// ([`Desktop::take_screen`]).
    pub fn take_screen(&mut self, logo: Option<Logo>, awaits_a_client: bool, now_us: i64) {
        self.desktop.take_screen(logo, awaits_a_client);
        self.want_frames(now_us);
    }

    /// Takes the screen from the firmware, or from another session's
    /// compositor that left the firmware's picture on it (decision 0269):
    /// its logo read from `firmware`, the directory of its BGRT
    /// ([`firmware_logo::DIRECTORY`]), and drawn in the handover frame
    /// ([`Session::take_screen`]), covering the content until a client
    /// draws where the compositor `awaits_a_client` of its own -- a
    /// desktop's shell, a greeter's login screen --, and where it
    /// `awaits_its_bar` -- a desktop's, whose shell draws one -- an
    /// application's window then waits for that bar
    /// ([`Desktop::await_the_bar`]). `None` is a screen nobody handed over
    /// -- the headless one --, left as it is. What was read is said.
    pub fn take_screen_from(
        &mut self,
        firmware: Option<&Path>,
        (awaits_a_client, awaits_its_bar): (bool, bool),
        now_us: i64,
    ) {
        let Some(directory) = firmware else {
            return;
        };
        let logo = match firmware_logo::read(directory) {
            Ok(Some(logo)) => {
                self.said.push(crate::journal::firmware_logo(format!(
                    "the firmware's logo, {}x{} at {},{}, is the handover frame's",
                    logo.image.width, logo.image.height, logo.x, logo.y
                )));
                Some(logo)
            }
            Ok(None) => {
                self.said.push(crate::journal::firmware_logo(String::from(
                    "the firmware describes no logo: the handover frame is black",
                )));
                None
            }
            Err(error) => {
                self.said.push(crate::journal::image_not_drawn(format!(
                    "the firmware's logo is not drawn: {}",
                    atomos_error::said(&error)
                )));
                None
            }
        };
        self.take_screen(logo, awaits_a_client, now_us);
        // A desktop's own client is its shell, whose bar takes its room
        // from the work area: an application's window waits for it. A
        // greeter's login screen draws no bar, and waits for none.
        if awaits_its_bar {
            self.desktop.await_the_bar(now_us);
        }
    }

    /// Whether the session, asked to stop, may stop at `now_us`: once the
    /// handover frame conceals the content and every head's last frame is
    /// on the screen -- at once where the screen was never handed over, or
    /// the session is away from the front, where nothing is drawn --, or
    /// [`STOP_BOUND_US`] after it was asked, however far the concealing
    /// got, which it says. The first call after the session was asked
    /// starts the concealing, through the passage or at once as the
    /// screen's pace judges it, and said ([`Desktop::conceal`]).
    pub fn may_stop(&mut self, now_us: i64) -> bool {
        if !self.stopping {
            return false;
        }
        let asked = if let Some(asked) = self.stop_asked_us {
            asked
        } else {
            self.desktop.conceal();
            self.want_frames(now_us);
            *self.stop_asked_us.insert(now_us)
        };
        if !self.in_front
            || (self.desktop.is_concealed()
                && (0..self.heads.len()).all(|index| !self.screen.is_busy(index)))
        {
            return true;
        }
        let bounded = now_us.saturating_sub(asked) >= STOP_BOUND_US;
        if bounded {
            self.said.push((
                Priority::Warning,
                &COMPOSITOR_CONCEALED_LATE,
                format!(
                    "the screen did not show the content concealed within {} ms of the stop: it \
                     is given up as it is",
                    STOP_BOUND_US / 1000
                ),
            ));
        }
        bounded
    }

    /// Gives the screen up as the session stops (decision 0294): where the
    /// handover frame alone is on it -- the session in front, the frame last
    /// shown drawn as the handover frame alone, no flip pending --, that
    /// frame is left on the screen for its next holder, which shows it from
    /// this compositor's end to its own first frame. Content is never left:
    /// the next master can read the frame. Said once wherever the screen
    /// was handed over (D-20261223-0423-2, detect and warn): that the frame
    /// was left; as a warning, that the device refused what was asked of
    /// it; or, at info, why it was not asked (`kept_from_leaving`),
    /// an ordinary end of a session that is not in front, still shows
    /// content, or has a head that takes no frame now. A screen never
    /// handed over -- the headless one -- holds no handover frame to leave,
    /// and nothing is said of it. Where the debug detail is on, it is
    /// switched off first ([`Session::set_debug_detail`]): what was kept is
    /// said, the frames still on their way unreported, and nothing the
    /// loop's last turns draw or show is recorded.
    pub fn give_up_screen(&mut self) {
        if self.switched.diagnosing {
            self.set_debug_detail(false);
        }
        if !self.desktop.screen_was_handed_over() {
            return;
        }
        let said = if let Some(why) = self.kept_from_leaving() {
            crate::journal::handover_frame_not_left(
                Priority::Info,
                format!("the handover frame is not left on the screen: {why}"),
            )
        } else {
            match self.screen.leave_shown() {
                Ok(()) => (
                    Priority::Info,
                    &COMPOSITOR_HANDOVER_FRAME_LEFT,
                    "the handover frame is left on the screen for its next holder".to_owned(),
                ),
                Err(error) => crate::journal::handover_frame_not_left(
                    Priority::Warning,
                    format!(
                        "cannot leave the handover frame on the screen: {}",
                        atomos_error::said(&error)
                    ),
                ),
            }
        };
        self.said.push(said);
    }

    /// Why the handover frame is not to be left on the screen, the first of
    /// the reasons that holds: the session not in front of its seat, a head
    /// whose frame last shown is not the handover frame alone -- its
    /// content, or nothing of this session's yet --, or a head that takes
    /// no frame now, a flip pending or the screen away or off. None where
    /// it is to be left.
    fn kept_from_leaving(&self) -> Option<String> {
        if !self.in_front {
            return Some("the session is not in front of its seat".to_owned());
        }
        if let Some(head) = self.heads.iter().find(|head| !head.shown_alone) {
            return Some(format!(
                "the frame last shown on {} is not the handover frame alone",
                head.name
            ));
        }
        self.heads
            .iter()
            .enumerate()
            .find(|&(index, _)| self.screen.is_busy(index))
            .map(|(_, head)| {
                format!(
                    "{} takes no frame now: a flip is pending, or the screen is away or off",
                    head.name
                )
            })
    }

    /// Whether the session is in front of its seat: always, without one.
    #[must_use]
    pub const fn is_in_front(&self) -> bool {
        self.in_front
    }

    /// How many clients it serves, the shell's and the greeter among them.
    #[must_use]
    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// How many of its clients are no part of the shell's -- of no role
    /// of `atomos_desktop_shell_v1`'s: the apps, which a session's end waits for
    /// ([`crate::ending`]). The shell's parts are stopped by their units
    /// once the compositor told systemd it stops (`STOPPING=1`), with its
    /// content concealed.
    #[must_use]
    pub fn app_count(&self) -> usize {
        let handle = self.display.handle();
        let backend = handle.backend_handle();
        self.clients
            .ids()
            .filter(|id| {
                backend.get_client_data(id).map_or(true, |data| {
                    !matches!(
                        data.downcast_ref::<ClientAccess>()
                            .map(ClientAccess::access),
                        Some(Access::Shell(_))
                    )
                })
            })
            .count()
    }

    /// Whether it is its logind session's display server: it holds its
    /// seat through logind, whose control of the session it took
    /// (`TakeControl`), as a compositor on a DRM device does. Headless, or
    /// nested in a session it was started in from a terminal, it is not.
    #[must_use]
    pub const fn is_display_server(&self) -> bool {
        self.seat.is_some()
    }

    /// Says the entries said since the last call: the diagnosis
    /// ([`Session::say_diagnosed`]), the overview's component held ready
    /// and each opening ([`crate::desktop::OverviewSaid`]) and the frames'
    /// records kept since ([`Session::set_debug_detail`]) to `journal`, at
    /// debug where its detail is debug (decision 0352), the records each an
    /// entry of [`frame_record::MESSAGE`] whose field [`frame_record::FIELD`]
    /// holds them, a line each, from a line of the source of its own; and
    /// every other entry through `record` -- the clients disconnected since,
    /// each with its process and the bound it passed as fields of their own
    /// ([`CLIENT_PID`], [`BOUND`]), the windows' first presentations since
    /// ([`Session::take_presented`]), and the keys counted where a test asked
    /// and they changed ([`Session::count_keys`]). The journal's limit is a
    /// line of the source's (decision 0256): the detail of a busy session --
    /// a record for every frame -- spends its own share, never the share of
    /// the entries a person and a test read, such as being asked to stop and
    /// each step of the end. And it records each answer a client owed for a
    /// quarter second or longer since as its entry of the catalogue
    /// ([`Desktop::take_overdue`]).
    pub fn say_said(&mut self, record: &mut impl FnMut(&Entry<'_>), journal: &mut dyn Journal) {
        for (priority, message, line) in self.take_said() {
            record(&Entry::new(priority, message, &line));
        }
        self.say_diagnosed(journal);
        for said in self.desktop.take_overview_said() {
            atomos_journal::debug_to(journal, said.text(), || said.fields());
        }
        for records in self.take_frame_records() {
            atomos_journal::debug_to(journal, frame_record::MESSAGE, || {
                vec![Field::new(frame_record::FIELD, &Technical(&records))]
            });
        }
        for dropped in std::mem::take(&mut self.dropped) {
            let line = dropped.to_string();
            let pid = dropped.pid().map(|pid| pid.to_string());
            record(
                &Entry::new(Priority::Warning, &COMPOSITOR_CLIENT_DISCONNECTED, &line)
                    .with(&disconnection(&dropped, pid.as_deref())),
            );
        }
        for line in self.take_presented() {
            record(&Entry::new(
                Priority::Info,
                &COMPOSITOR_WINDOW_FIRST_PRESENTED,
                &line,
            ));
        }
        for overdue in self.desktop.take_overdue() {
            overdue.say();
        }
        self.say_keys_counted(record);
    }

    /// The frames' records kept since the last call, taken: each what an
    /// entry of the journal holds, FL-15's objects a line each
    /// ([`crate::frame_record`]).
    pub fn take_frame_records(&mut self) -> Vec<String> {
        std::mem::take(&mut self.frame_records)
    }

    /// The entries said since the last call, taken.
    pub fn take_said(&mut self) -> Vec<Said> {
        let mut said = std::mem::take(&mut self.said);
        said.append(&mut self.screen.take_said());
        said.append(&mut self.desktop.take_said());
        said.extend(
            self.gate
                .take_said()
                .map(|held_back| (Priority::Info, &COMPOSITOR_INPUT_HELD_BACK, held_back)),
        );
        if let Some(keeper) = &mut self.keeper {
            said.append(&mut keeper.take_said());
        }
        said
    }

    /// Makes the session a kiosk's, at `now_us`: its windows laid out full
    /// screen on the primary monitor ([`Desktop::set_kiosk`]), no key kept
    /// but `kiosk`'s administrator's chord, one client served at a time,
    /// and every monitor blanked after `kiosk`'s time without input, where
    /// it names one.
    pub fn set_kiosk(&mut self, kiosk: Kiosk, now_us: i64) {
        self.desktop.set_kiosk();
        // A kiosk never locks itself (D6 of lock-screen.md), whatever
        // `keep_lock` before found.
        self.stop_locking();
        self.input.set_keys(Keys::Kiosk(kiosk.administrator_key));
        self.blanking = kiosk
            .blank_after_us
            .map(|after_us| Blanking::new(after_us, now_us));
    }

    /// Whether the screen is blank for want of input.
    #[must_use]
    pub fn is_blanked(&self) -> bool {
        self.blanking.as_ref().is_some_and(Blanking::is_blanked)
    }

    /// Makes the session a greeter's: it serves the greeter alone, the
    /// login screen's unit's connections, and closes every other before a
    /// byte of it is read ([`Session::accept`]); and it keeps the virtual
    /// terminals' keys alone from here on, as GNOME's login screen does
    /// ([`Keys::Greeter`]).
    pub fn set_greeter(&mut self) {
        self.served = Served::Greeter;
        // The login screen has no session to lock.
        self.stop_locking();
        self.input.set_keys(Keys::Greeter);
    }

    /// Keeps the session's lock in `record` from here on, and starts it as
    /// the record handed back says -- locked, before any client is served
    /// or frame drawn, where the compositor before this one left the session
    /// locked or changing its lock ([`Desktop::keep_lock`]): a desktop's
    /// step. Where the session grants the lock role, it locks itself from
    /// here on (`session::locking`), and a lock it starts in is its own:
    /// only the person's authentication ends it
    /// ([`Session::person_authenticated`]). A session made a kiosk's or a
    /// greeter's after this ([`Session::set_kiosk`],
    /// [`Session::set_greeter`], as `main` does) gives its own lock up.
    pub fn keep_lock(&mut self, record: lock_record::Record) {
        let start = record.start();
        self.desktop.keep_lock(record);
        // The time the lock's frames are asked for at. The screen's clock
        // reads wherever the session runs (as at a kiosk's client's
        // connection); were it not to, the clients' last reading stands in.
        let now_us = self.now_us().unwrap_or(self.desktop.dispatched_us);
        self.start_locking(start, now_us);
    }

    /// Serves a client of the public socket: it sees the public globals
    /// alone (`atomos_wayland::access`).
    ///
    /// # Errors
    ///
    /// [`Unserved`]: past a bound of the connections, or when the stream
    /// cannot be duplicated or made non-blocking.
    pub fn insert_client(&mut self, stream: UnixStream) -> Result<(), Unserved> {
        self.insert(stream, ClientAccess::public())
    }

    /// Serves a client of `role` on `stream`, as [`Session::accept`] serves
    /// one whose process the grant judged a component's or the greeter's
    /// ([`shell::grant`]): the way a test serves a component of the shell,
    /// or the greeter, its connection. It sees the privileged globals its
    /// role is given (desktop-quality SE-17), and no other client ever can.
    /// A program may hold more than one such connection. Its `process`, a
    /// pidfd of the program, is what the desktop ends it through where it
    /// stops answering (`desktop::liveness`). The protected dialog is never
    /// served so: its role comes only with a live question's cookie, from
    /// the login daemon ([`Session::attend_questions`]), so `role` is one
    /// the compositor hands ([`shell::HandedRole`]). Built only with the
    /// crate's `harness` feature, which only tests turn on: no program has
    /// it (`testing-only`, C-CRYPTO-3), so a program's shell client is
    /// served only as [`shell::grant`] judged its process.
    ///
    /// # Errors
    ///
    /// [`Unserved`]: past a bound of the connections, or when the stream
    /// cannot be duplicated or made non-blocking.
    #[cfg(feature = "harness")]
    pub fn insert_shell_client(
        &mut self,
        stream: UnixStream,
        role: shell::HandedRole,
        process: Option<Arc<OwnedFd>>,
    ) -> Result<(), Unserved> {
        self.insert(
            stream,
            ClientAccess::shell(role.shell_role()).with_process(process),
        )
    }

    /// Serves `stream` as a client of `access`, dispatched on its own
    /// (`atomos_wayland::clients`), where the bounds of the connections
    /// allow it.
    fn insert(&mut self, stream: UnixStream, access: ClientAccess) -> Result<(), Unserved> {
        let overview = *access.access() == Access::Shell(ShellRole::Overview);
        self.clients
            .insert(&mut self.display.handle(), stream, Arc::new(access))?;
        if overview {
            self.desktop.await_overview_component();
        }
        Ok(())
    }

    /// Takes what the listening socket brought: a client to serve, or a
    /// line about accepting to say.
    pub fn accept(&mut self, accepted: Accepted) {
        match accepted {
            // A kiosk serves its program alone, one connection at a time.
            Accepted::Client { stream, process } if self.desktop.is_kiosk() => {
                self.connect_kiosk_client(stream, process);
            }
            Accepted::Client { stream, process } => {
                let (access, said) = shell::grant::access(
                    &stream,
                    self.uid,
                    self.served,
                    Path::new(shell::grant::PROCESSES),
                );
                self.said.extend(said);
                // A greeter's refuses every client but the greeter: the
                // connection closed here, unread.
                if let Some(access) = access {
                    self.accept_as(Accepted::Client { stream, process }, || {
                        ClientAccess::new(access)
                    });
                }
            }
            accepted => self.accept_as(accepted, ClientAccess::public),
        }
    }

    /// Hands each socket a sandbox made since the last turn to `listen`,
    /// which adds it to the loop. A socket `listen` refuses -- epoll's
    /// watches used up, or no memory -- is closed and said: one sandbox's
    /// socket never ends the session, nor keeps the others from being
    /// listened on.
    pub fn listen_on_sandboxes(
        &mut self,
        mut listen: impl FnMut(ContextListenerSource) -> Result<(), atomos_event_loop::Error>,
    ) {
        for context in self.desktop.take_security_contexts() {
            let source = ContextListenerSource::new(context);
            // The socket by the one name its source was given, as every
            // line names it (`atomos_wayland::naming`).
            let socket = source.name().to_owned();
            if let Err(error) = listen(source) {
                self.said.push((
                    Priority::Warning,
                    &COMPOSITOR_SANDBOX_SOCKET_LOST,
                    format!(
                        "{socket} is given up, as the loop refused it: {}",
                        atomos_error::said(&error)
                    ),
                ));
            }
        }
    }

    /// Takes what a sandbox's socket brought: a client to serve as that
    /// sandbox's app, with `identity`, or a line to say.
    pub fn accept_sandboxed(&mut self, accepted: Accepted, identity: SandboxIdentity) {
        self.accept_as(accepted, || ClientAccess::sandboxed(identity));
    }

    /// What a socket brought, a client served with the access `access`
    /// makes, the process the kernel named as it connected, and where that
    /// process runs, read once now: what the person's Force Quit ends
    /// (`desktop::liveness`, `desktop::termination`).
    fn accept_as(&mut self, accepted: Accepted, access: impl FnOnce() -> ClientAccess) {
        match accepted {
            Accepted::Client { stream, process } => {
                let placed = self.desktop.placed_as_connected(process.as_ref(), self.uid);
                self.serve(
                    stream,
                    access()
                        .with_process(process.map(Arc::new))
                        .with_placed(placed),
                );
            }
            Accepted::Resumed(said)
            | Accepted::Shut(said)
            | Accepted::Refused {
                said: Some(said), ..
            } => self.said.push(said),
            Accepted::Refused { said: None, .. } => {}
        }
    }

    /// Where what the machine took of the dispatching thread's clock is
    /// read, which the compositor says at its start
    /// (`atomos_wayland::clients::machine`).
    #[must_use]
    pub fn machine(&self) -> &Machine {
        self.clients.machine()
    }

    /// Serves `stream` as a client of `access`, or says why it could not be.
    fn serve(&mut self, stream: UnixStream, access: ClientAccess) {
        if let Err(error) = self.insert(stream, access) {
            self.client_refused(&error);
        }
    }

    /// Says why a client could not be served, where it is to be said: a
    /// role's refusal by a bound of the connections always, an app's at
    /// most once in `REFUSALS_SAID_EVERY`, with those unsaid since
    /// (`atomos_wayland::clients::connections`).
    fn client_refused(&mut self, error: &Unserved) {
        if error.is_said() {
            self.said.push(crate::journal::client_not_served(format!(
                "a client could not be served: {}",
                atomos_error::said(error)
            )));
        }
    }

    /// When the apps' refusals of a connection left unsaid are to be said
    /// ([`Session::say_refusals_overdue`]): a time the loop wakes by, at
    /// rest too. `None` where none waits.
    #[must_use]
    pub fn refusals_due(&self) -> Option<Instant> {
        self.clients.refusals_due()
    }

    /// Says the apps' refusals of a connection left unsaid, once their
    /// interval has passed at `now`, though no refusal followed to carry
    /// them: each turn asks.
    pub fn say_refusals_overdue(&mut self, now: Instant) {
        if let Some(unsaid) = self.clients.refusals_overdue(now) {
            self.said.push(crate::journal::client_not_served(format!(
                "clients could not be served: {unsaid}"
            )));
        }
    }

    /// Serves `stream`, connected by `process`, as the kiosk's program's
    /// client, where no client is connected; closes it at once where one
    /// is.
    fn connect_kiosk_client(&mut self, stream: UnixStream, process: Option<OwnedFd>) {
        self.kiosk_client_left();
        if self.kiosk_client.is_some() {
            drop(stream);
            self.said.push((
                Priority::Warning,
                &COMPOSITOR_KIOSK_CLIENT_REFUSED,
                "refused a second client of the kiosk, while one is connected".to_owned(),
            ));
            return;
        }
        // The time its first frame is counted from. The screen's clock
        // reads wherever the session runs; were it not to, the clients'
        // last reading stands in.
        let connected_us = self.now_us().unwrap_or(self.desktop.dispatched_us);
        // A client of the public socket, as every client of the kiosk's
        // is; what the display holds of it says once it left.
        let placed = self.desktop.placed_as_connected(process.as_ref(), self.uid);
        let access = Arc::new(
            ClientAccess::public()
                .with_process(process.map(Arc::new))
                .with_placed(placed),
        );
        match self.clients.insert(
            &mut self.display.handle(),
            stream,
            Arc::<ClientAccess>::clone(&access),
        ) {
            Ok(client) => {
                self.kiosk_client = Some(Connected {
                    client: client.id(),
                    access,
                    since_us: connected_us,
                    shown: false,
                });
                self.said.push((
                    Priority::Info,
                    &COMPOSITOR_KIOSK_PROGRAM_CONNECTED,
                    "the kiosk's program connected".to_owned(),
                ));
            }
            Err(error) => self.client_refused(&error),
        }
    }

    /// Forgets the kiosk's program's connection where it ended, and says
    /// so.
    fn kiosk_client_left(&mut self) {
        if self
            .kiosk_client
            .take_if(|connected| connected.access.is_disconnected())
            .is_some()
        {
            self.said.push((
                Priority::Info,
                &COMPOSITOR_KIOSK_PROGRAM_LEFT,
                "the kiosk's program left; waiting for it to connect again".to_owned(),
            ));
        }
    }

    /// Hands on first what the seat's devices brought, where their
    /// descriptor says they brought something ([`Self::read_devices`]),
    /// then reads every client's requests and acts on them, each client on
    /// its own: a client whose request the compositor failed in, that held
    /// it too long or that holds too much is disconnected, and that is
    /// said; schedules a frame where something changed or a client waits
    /// for one.
    ///
    /// The devices go first so that a client's round trip (`wl_display.sync`)
    /// is answered only after what the devices brought before it was read:
    /// a client may wait for such an answer before it repeats a key held
    /// past its delay, so that a compositor late with the release makes no
    /// repeat. The loop hands the devices' descriptor and the clients' in no
    /// fixed order. Measured in a QEMU guest bounded to a share of a
    /// processor (block keysarrive, 2026-12-29): a key tapped for 10 ms came
    /// twice in the Console -- `mmkdir` for `mkdir` -- in six of six rounds
    /// whose first key's release waited 0.58 to 3.4 s behind a frame, past
    /// GTK's delay of 500 ms; with the devices read first, in none of ten
    /// rounds behind frames of 0.77 to 4.6 s. GTK's own code of the repeat
    /// (`gdk/wayland`, `keyboard_repeat`) was not read in the block.
    ///
    /// # Errors
    ///
    /// When the devices' events cannot be read, the clients' sockets cannot
    /// be polled or the dispatching thread's processor clock cannot be read
    /// ([`clients::Error`]), which ends the session. A message the server's
    /// side of the wire refuses, or a handler's panic, ends its client alone
    /// and is said, never the session.
    pub fn dispatch_clients(&mut self, now_us: i64) -> Result<(), Error> {
        if self
            .seat
            .as_ref()
            .is_some_and(|seat| seat.devices.brought())
        {
            self.read_devices(now_us)?;
        }
        self.desktop.dispatched_us = now_us;
        self.clients
            .dispatch(&mut self.display, &mut self.desktop)?;
        self.follow_lock_clients(now_us);
        self.dropped.extend(self.clients.take_dropped());
        for held in self.clients.take_held() {
            self.said
                .push((Priority::Notice, &COMPOSITOR_CLIENT_HELD, held.to_string()));
        }
        let ended = self.clients.take_ended();
        let pictures_gone = self.desktop.take_pictures_gone();
        self.kiosk_client_left();
        self.count_commits();
        self.follow_questions();
        self.desktop.repick_if_stale(milliseconds(now_us));
        self.place_cursor(None);
        self.desktop.send_pings(now_us);
        self.want_frames(now_us);
        if self.switched.diagnosing {
            self.diagnose_ends(&ended, pictures_gone);
        }
        self.flush();
        Ok(())
    }

    /// Counts the windows' commits of new pixels in the frame record of
    /// each head they show on; then the windows destroyed leave it.
    fn count_commits(&mut self) {
        for commit in self.desktop.take_commits() {
            for (index, head) in self.heads.iter().enumerate() {
                if head.view.area().intersection(commit.area).is_some() {
                    self.frames.committed(index, commit.at_us, commit.window);
                }
            }
        }
        for window in self.desktop.take_destroyed() {
            self.frames.destroyed(window);
        }
    }

    /// Tells the frame record whether the session is in front with its
    /// monitors on, at `now_us`: only then are its frames judged.
    fn follow_showing(&mut self, now_us: i64) {
        let showing = self.in_front && !self.is_blanked();
        self.frames.set_active(showing, now_us);
    }

    /// The head at `index` has something new to draw at `now_us`: it draws
    /// anew, and its frame record counts what waits from then.
    fn want_drawn(&mut self, index: usize, now_us: i64) {
        let head = &mut self.heads[index];
        head.dirty = true;
        head.clock.schedule_update(now_us);
        let estimate = head.clock.max_update_time_estimate_us().unwrap_or(0);
        self.frames.changed(index, now_us, estimate);
    }

    /// Hands `event` of the devices to whom it is for, and does what a key
    /// asks of the session; lights the keyboards as the locks are, and
    /// schedules a frame where something changed.
    pub fn input(&mut self, event: Event, now_us: i64) {
        if let Event::Touchscreen { .. } | Event::TabletGone { .. } | Event::ToolSeen { .. } = event
        {
            // No person's input: neither held back nor woken by.
            let _none = self.input.handle(event, &mut self.desktop);
            self.flush();
            return;
        }
        if let Some((at_us, locked)) = self.desktop.take_lock_change() {
            let change = if locked {
                gate::Change::Locked
            } else {
                gate::Change::Unlocked
            };
            self.gate.mark(at_us, change);
        }
        if !self.gate.admits(&event) {
            return;
        }
        if let Some(blanking) = &mut self.blanking {
            match blanking.heard(&event, now_us) {
                Heard::Passed => {}
                Heard::Swallowed => return,
                Heard::Woke => {
                    self.unblank(now_us, "the screen is on again: input woke it");
                    return;
                }
                Heard::WokeLettingGo => {
                    self.unblank(now_us, "the screen is on again: input woke it");
                }
            }
        }
        let moved_us = match &event {
            Event::Motion { time_us, .. } | Event::Position { time_us, .. } => Some(*time_us),
            _ => None,
        };
        if let Some(request) = self.input.handle(event, &mut self.desktop) {
            self.request(request, now_us);
        }
        self.place_cursor(moved_us);
        let leds = self.input.leds();
        if leds != self.leds {
            self.leds = leds;
            if let Some(seat) = &mut self.seat {
                seat.devices.set_leds(leds);
            }
        }
        self.desktop.send_pings(now_us);
        self.want_frames(now_us);
        self.flush();
    }

    /// The pointer put where it shows, where it moved -- by an input at
    /// `input_us`, where one moved it -- or its image changed: on the
    /// screen's cursor planes where they take it, drawn into the frames
    /// otherwise; a change between the two redraws where it was.
    fn place_cursor(&mut self, input_us: Option<i64>) {
        if !self.desktop.take_cursor_changed() {
            return;
        }
        let views: Vec<View> = self.heads.iter().map(|head| head.view).collect();
        let on_planes = self
            .screen
            .place_cursor(&mut self.desktop, &views, input_us);
        self.desktop.set_cursor_on_planes(
            views
                .iter()
                .zip(on_planes)
                .filter(|(_, on)| *on)
                .map(|(view, _)| view.origin)
                .collect(),
        );
        self.said.append(&mut self.screen.take_said());
    }

    /// Schedules the frames what changed asks for: every head's where the
    /// desktop changed, which draws each anew; the primary's alone where
    /// only a client waits for a frame callback.
    fn want_frames(&mut self, now_us: i64) {
        if self.desktop.is_damaged() {
            self.redraw_heads(0, now_us);
        } else if self.desktop.wants_frame() {
            self.heads[0].clock.schedule_update(now_us);
        }
        // A content update timed for later asks the primary for its frame.
        if let (Some(target_us), Some(primary)) =
            (self.desktop.pacing_deadline(), self.heads.first_mut())
        {
            primary.clock.add_future_time(target_us, now_us);
        }
    }

    /// Every head from the one at `first` on is asked for a frame drawn
    /// anew ([`Session::want_drawn`]).
    fn redraw_heads(&mut self, first: usize, now_us: i64) {
        for index in first..self.heads.len() {
            self.want_drawn(index, now_us);
        }
    }

    /// The session left the front: the devices are let go, and what that
    /// released is handed on; the clients with the keyboard and the pointer
    /// are told they left, every key is up, its locks kept, and the switch
    /// is cancelled; nothing is drawn.
    fn leave_front(&mut self, now_us: i64) -> Result<(), Error> {
        self.gate.mark(now_us, gate::Change::Left);
        self.in_front = false;
        self.follow_showing(now_us);
        // A background session shows no question (decision 0293 rules 2
        // to 4, roadmap M22.227).
        self.desktop.cancel_prompts(Cancel::Switched);
        self.follow_questions();
        self.switching = None;
        // Another holder draws now: what is on the screen is not ours, nor
        // a lock's.
        for head in &mut self.heads {
            head.drawn_alone = false;
            head.shown_alone = false;
            head.lock_shown = false;
        }
        self.ask_devices(now_us, |devices| {
            devices.suspend();
            Ok(())
        })?;
        self.desktop.set_in_front(false, milliseconds(now_us));
        self.input.lose_keys(&mut self.desktop);
        self.screen.set_active(false);
        // Leaving locks, whichever way (D-20261230-0127): away, nothing of
        // the session is on the screen, so the lock is shown at once.
        self.lock_follows_front(now_us);
        // Away, no monitor shows the session's frames.
        self.wait_for_first_frames(|_| false);
        self.flush();
        Ok(())
    }

    /// The session is in front again: the monitors read again and laid
    /// out, a failure to read them said; the devices taken again and read,
    /// the keyboard and the pointer given where they belong, a frame that
    /// was never shown answered, and the whole screen drawn anew.
    fn come_to_front(&mut self, now_us: i64) -> Result<(), Error> {
        self.gate.mark(now_us, gate::Change::Returned);
        self.in_front = true;
        self.follow_showing(now_us);
        self.switching = None;
        if self
            .blanking
            .as_mut()
            .is_some_and(|blanking| blanking.show(now_us))
        {
            self.unblank(now_us, "the screen is on again: the session is in front");
        }
        self.screen.set_active(true);
        self.screen.invalidate();
        // Away, the device was not the session's to probe: a monitor
        // plugged meanwhile was read without its modes, or not at all.
        if let Err(error) = self.hotplugged(now_us) {
            self.say_failure("the monitors could not be read again", &error);
        }
        self.ask_devices(now_us, |devices| devices.resume())?;
        self.desktop.set_in_front(true, milliseconds(now_us));
        for head in &mut self.heads {
            for waiting in &mut head.waiting {
                waiting.at_us.get_or_insert(now_us);
            }
        }
        self.desktop.redraw();
        self.want_frames(now_us);
        // In front, sleep is held up until the screen is shown locked.
        self.lock_follows_front(now_us);
        self.flush();
        Ok(())
    }

    /// Reads what logind said of the session, and follows it: away from
    /// the front, the devices go and nothing is drawn; back, they are taken
    /// again and the whole screen is drawn anew. A lock, and a sleep about
    /// to begin, lock the session where it locks itself, and are said where
    /// it does not; an unlock is said and refused (`session::locking`).
    ///
    /// # Errors
    ///
    /// When the bus failed, logind left it, or the devices cannot be read
    /// or taken again.
    pub fn read_logind(&mut self, now_us: i64) -> Result<(), Error> {
        let Some(seat) = &self.seat else {
            return Ok(());
        };
        let logind = Rc::clone(&seat.logind);
        // Signals that came while the compositor waited for an answer of
        // its own were read off the socket then, and wake no loop: they
        // are read here, until following them brought no more.
        loop {
            let changes = logind.borrow_mut().changes()?;
            if changes.is_empty() {
                return Ok(());
            }
            for change in changes {
                match change {
                    Change::Active(true) if !self.in_front => {
                        self.come_to_front(now_us)?;
                        self.said.push((
                            Priority::Notice,
                            &COMPOSITOR_SESSION_IN_FRONT,
                            String::from("the session is in front again"),
                        ));
                    }
                    Change::Active(false) if self.in_front => {
                        self.leave_front(now_us)?;
                        self.said.push(crate::journal::session_away(String::from(
                            "the session left the front",
                        )));
                    }
                    Change::Paused {
                        device,
                        kind: Pausing::Asked,
                    } => {
                        // Asked on a seat without virtual terminals: nothing
                        // is drawn from now on, and logind may hand it on.
                        self.screen.set_active(false);
                        logind.borrow_mut().paused(device)?;
                    }
                    Change::Lost => return Err(logind::Error::Lost.into()),
                    Change::Lock => self.asked_to_lock(Cause::Asked, now_us),
                    Change::Unlock => self.unlock_refused(),
                    Change::Sleep(sleeping) => {
                        // What was typed before the machine went to sleep
                        // is not handed on after it. The wake is no mark:
                        // what was typed after it is the new state's
                        // (input::gate).
                        // The frames each output kept are said before it
                        // sleeps (frame_record, M7.75).
                        if sleeping {
                            self.gate.mark(now_us, gate::Change::Slept);
                            self.frames.finish(now_us);
                        }
                        self.slept(sleeping, now_us);
                    }
                    // As the session is already; taken already, or gone:
                    // what follows is the session's leaving the front, or
                    // libinput's own removal of a device.
                    Change::Active(_) | Change::Paused { .. } | Change::Resumed { .. } => {}
                }
            }
        }
    }

    /// Does what a key asked of the session.
    ///
    /// A switch of the virtual terminal is logind's to make. A session that
    /// locks itself locks first, before logind is asked (D-20261230-0127,
    /// decision 0269 point 5), and stays locked whatever logind answers; then
    /// logind is asked: a switch it refuses changes nothing else on the screen.
    /// Once it said yes, the session lets go of its picture at once
    /// ([`Screen::set_active`]), before logind -- which answers before it
    /// pauses the session -- gives DRM's master to the next session (decision
    /// 0293, rule 3). Where logind said yes but has not said the session left
    /// within [`SWITCH_WAIT_US`], logind is asked, and the session follows its
    /// answer ([`Session::advance`]).
    fn request(&mut self, request: Request, now_us: i64) {
        match request {
            Request::Lock => self.asked_to_lock(Cause::Keys, now_us),
            Request::SwitchToTerminal(terminal) => {
                let Some(seat) = &self.seat else {
                    self.said.push(crate::journal::switch_not_made(
                        Priority::Info,
                        format!(
                            "no switch to virtual terminal {terminal}: the session has no seat"
                        ),
                    ));
                    return;
                };
                let logind = Rc::clone(&seat.logind);
                let own = logind.borrow().terminal();
                if own == Some(terminal) {
                    // In front already: logind switches nothing.
                    return;
                }
                // Announced: every question ends as the person asks to
                // leave, before logind is asked and the screen let go of
                // (decision 0294 point 6), whatever logind answers.
                self.desktop.cancel_prompts(Cancel::Switched);
                self.follow_questions();
                self.lock_before_switch(own, now_us);
                // A session with no terminal of its own is refused by
                // `switch_to` before logind is asked, and keeps its
                // picture: a yes always comes from a session in front.
                let switched = logind.borrow_mut().switch_to(terminal);
                match switched {
                    Ok(()) => {
                        self.screen.set_active(false);
                        self.switching = Some(Switching {
                            until_us: now_us + SWITCH_WAIT_US,
                            logind,
                            unanswered: 0,
                        });
                    }
                    Err(error) => self.said.push(crate::journal::switch_not_made(
                        Priority::Warning,
                        format!(
                            "no switch to virtual terminal {terminal}: {}",
                            atomos_error::said(&error)
                        ),
                    )),
                }
            }
        }
    }

    /// A switch logind accepted, of which it has not said within
    /// [`SWITCH_WAIT_US`] that the session left the front: `logind` is
    /// asked whether it still has the session in front, and its answer is
    /// followed and said. Away, the session leaves the front -- its leaving
    /// was still on its way --; still in front, the screen let go of for the
    /// switch is drawn again whole. A logind that does not answer within
    /// [`logind::ANSWER`] is hung, not gone: nothing is drawn on a guess,
    /// the screen stays let go, and logind is asked again after another
    /// wait; the fault is said once, and logind's answer when it comes.
    ///
    /// # Errors
    ///
    /// When logind answers no question any more, or the session cannot
    /// follow what it said.
    fn switch_overdue(&mut self, switching: Switching, now_us: i64) -> Result<(), Error> {
        let waited_ms = SWITCH_WAIT_US / 1000;
        let Switching {
            logind, unanswered, ..
        } = switching;
        let asked = logind.borrow_mut().ask_active();
        let changed = match asked {
            Ok(changed) => changed,
            Err(error) if error.unanswered() => {
                if unanswered == 0 {
                    self.said.push((
                        Priority::Warning,
                        &COMPOSITOR_LOGIND_UNANSWERED,
                        format!(
                            "logind accepted a switch of the virtual terminal, had not said \
                             within {waited_ms} ms that the session left the front, and did not \
                             answer within {} ms whether it is in front: the screen stays let \
                             go, and logind is asked again every {waited_ms} ms until it answers",
                            logind::ANSWER.as_millis()
                        ),
                    ));
                }
                self.switching = Some(Switching {
                    until_us: self.now_us()? + SWITCH_WAIT_US,
                    logind,
                    unanswered: unanswered.saturating_add(1),
                });
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        if unanswered > 0 {
            self.said.push((
                Priority::Notice,
                &COMPOSITOR_LOGIND_ANSWERED_AGAIN,
                format!("logind answered again, after {unanswered} ask(s) it left unanswered"),
            ));
        }
        let (message, said) = if logind.borrow().is_active() {
            (
                &COMPOSITOR_SWITCH_NOT_DONE,
                format!(
                    "logind accepted a switch of the virtual terminal, and {waited_ms} ms later \
                     it says the session is still in front: the screen is drawn again"
                ),
            )
        } else {
            (
                &COMPOSITOR_SWITCH_LEFT_UNSAID,
                format!(
                    "logind accepted a switch of the virtual terminal and had not said within \
                     {waited_ms} ms that the session left the front; asked, it says the session \
                     is away"
                ),
            )
        };
        self.said.push((Priority::Warning, message, said));
        // What logind's answer changed is followed as its word is; where it
        // changed nothing, the session is in front, and only the screen let
        // go for the switch is to be drawn again.
        self.read_logind(now_us)?;
        if !changed && self.in_front {
            self.screen.set_active(true);
            self.screen.invalidate();
            self.desktop.redraw();
            self.want_frames(now_us);
        }
        Ok(())
    }

    /// Tells the shell's components what changed, each its next piece
    /// where its connection has room, sends every client what was queued
    /// for it, and awaits room on the connections of the components that
    /// have more to be told: the loop wakes once one has
    /// ([`serve_clients`]' source of [`Clients::room_waker`]).
    pub fn flush(&mut self) {
        // The login daemon and the observer are told what changed of the
        // session too: a click or a key that moved focus is followed by a flush.
        self.follow_questions();
        // The windows' layouts that settled since, kept, and written where
        // they are kept in a file.
        self.desktop.keep_layouts();
        if let Some(keeper) = &self.keeper
            && let Some(record) = self.desktop.take_record()
        {
            keeper.write(record);
        }
        self.follow_observation();
        let display = self.display.handle();
        let clients = &self.clients;
        self.desktop
            .tell_shell(|client| clients.room(&display, client));
        // A client whose socket is full or gone is disconnected by the
        // display; the others are not held up.
        let _flushed = self.display.flush_clients();
        self.clients.await_room(&self.desktop.shell_waiting());
    }

    /// The time the session next has something to do without being woken
    /// by a client or the device -- a frame, the removal of a monitor's
    /// global gone, the switcher's list shown, a window asked to close
    /// from the overview come back, a client's ping reaching its bound, the
    /// answer a client owes reaching a quarter second unrecorded, or a held
    /// key's repeat --, in microseconds.
    #[must_use]
    pub fn deadline(&self) -> Option<i64> {
        self.heads
            .iter()
            .enumerate()
            .flat_map(|(index, head)| {
                let presentation = head.waiting.front().and_then(|waiting| waiting.at_us);
                let frame = head
                    .clock
                    .ready_time()
                    .filter(|_| !self.screen.is_busy(index));
                let overdue = head
                    .waiting
                    .iter()
                    .find(|waiting| {
                        waiting.drew != Drew::Nothing
                            && waiting.at_us.is_none()
                            && !waiting.overdue_said
                    })
                    .map(|waiting| waiting.committed_us + FLIP_OVERDUE_US);
                [presentation, frame, overdue]
            })
            .flatten()
            .chain(self.screen.commit_deadline())
            .chain(self.desktop.retired_deadline())
            .chain(self.desktop.deadline())
            .chain(self.desktop.answer_deadline())
            .chain(self.desktop.pacing_deadline())
            .chain(self.desktop.record_deadline())
            .chain(self.blank_deadline())
            .chain(self.desktop.handover_deadline())
            .chain(self.desktop.bar_deadline())
            .chain(self.desktop.attribution_deadline())
            .chain(
                self.stop_asked_us
                    .map(|asked| asked.saturating_add(STOP_BOUND_US)),
            )
            .chain(self.switching.as_ref().map(|switching| switching.until_us))
            .chain(self.input.repeat_deadline())
            .min()
    }

    /// When every monitor is to be blanked, where they blank and are on:
    /// not while a frame is on its way to one -- they blank once idle, and
    /// the flip's event wakes the loop for it.
    fn blank_deadline(&self) -> Option<i64> {
        self.blanking
            .as_ref()
            .filter(|_| self.in_front && !self.any_head_busy())
            .and_then(Blanking::deadline)
    }

    /// Whether a head cannot take a frame now.
    fn any_head_busy(&self) -> bool {
        (0..self.heads.len()).any(|index| self.screen.is_busy(index))
    }

    /// Every monitor turned on again at `now_us`, `said` said of it: drawn
    /// whole from the next frames.
    fn unblank(&mut self, now_us: i64, said: &str) {
        self.screen.unblank();
        self.follow_showing(now_us);
        self.screen.invalidate();
        self.desktop.redraw();
        self.want_frames(now_us);
        self.said
            .push((Priority::Info, &COMPOSITOR_SCREEN_ON, said.to_owned()));
    }

    /// Every monitor turned off at `now_us`, once their time without input
    /// has passed: while the session is in front and no frame is on its
    /// way to one.
    fn blank_when_due(&mut self, now_us: i64) {
        if !self.in_front || self.any_head_busy() {
            return;
        }
        let Some(blanking) = self
            .blanking
            .as_mut()
            .filter(|blanking| blanking.deadline().is_some_and(|at| at <= now_us))
        else {
            return;
        };
        let seconds = blanking.after_s();
        match self.screen.blank() {
            Ok(()) => {
                blanking.blank();
                self.follow_showing(now_us);
                self.said.push((
                    Priority::Info,
                    &COMPOSITOR_SCREEN_OFF,
                    format!("the screen is off: {seconds} s without input"),
                ));
            }
            Err(error) => {
                // Tried again after another such time.
                blanking.show(now_us);
                self.said.push((
                    Priority::Warning,
                    &COMPOSITOR_SCREEN_NOT_OFF,
                    format!(
                        "the screen could not be turned off: {}",
                        atomos_error::said(&error)
                    ),
                ));
            }
        }
    }

    /// Does what is due at `now_us`, once the loop read every client: the
    /// answers owed for a quarter second recorded, and the clients whose
    /// ping reached its bound marked, a component of the shell among them
    /// ended -- so that no client is recorded or marked whose answer only
    /// waited to be read --; then commits the frames held for their blanks
    /// whose points have come, follows logind's answer where a switch it
    /// accepted was not said made in time ([`SWITCH_WAIT_US`]), the
    /// desktop's own -- the switcher's list shown, a departed window come
    /// back --, presents the frames whose time has come, and dispatches the
    /// frames the clocks ask for, head by head.
    ///
    /// # Errors
    ///
    /// When the screen fails to draw; or where logind, asked whether the
    /// session is still in front, answers no question any more -- refused,
    /// gone from the bus, an answer of another shape -- or the session
    /// cannot follow what it said ([`Session::read_logind`]): the session
    /// cannot know whether its screen is its own, and ends, as where logind
    /// left the bus.
    pub fn advance(&mut self, now_us: i64) -> Result<(), Error> {
        self.desktop.expire_pings(now_us);
        let stepped = self.step(now_us);
        self.tell_lock_heard();
        stepped
    }

    /// Does what is due at `now_us` but the pings' bound: commits the
    /// frames held for their blanks whose points have come, follows
    /// logind's answer where a switch it accepted was not said made in time
    /// ([`SWITCH_WAIT_US`]), repeats a held key, the desktop's own -- the
    /// switcher's list shown --, then presents the frames whose time has come and
    /// dispatches the frames the clocks ask for, head by head. A page flip is read in the middle of the loop's turn, before the
    /// clients may be, so it marks no client ([`Self::advance`] does, at
    /// the turn's end).
    fn step(&mut self, now_us: i64) -> Result<(), Error> {
        // A frame held for its blank goes first: its point is half a
        // refresh before its latch, and no other head's drawing in this
        // turn may take that from it.
        self.commit_held_frames(now_us)?;
        if let Some(switching) = self
            .switching
            .take_if(|switching| switching.until_us <= now_us)
        {
            self.switch_overdue(switching, now_us)?;
        }
        self.follow_darkness(now_us);
        self.input.repeat(now_us, &mut self.desktop);
        self.desktop.advance(now_us);
        self.attributed.extend(self.desktop.take_attributed(now_us));
        // Content updates due apply where no frame does, drawn as commits are.
        if self.desktop.release_due(now_us) {
            self.follow_damage(now_us);
        }
        if self.desktop.take_motion_woken() {
            self.statistics.record_motion_wakeup();
        }
        // The handover frame waited for content until its deadline: what
        // there is is revealed, from the next frame where one is drawn --
        // away from the front, the deadline is past all the same.
        if self.desktop.reveal_past_deadline(now_us, self.in_front) {
            self.want_frames(now_us);
        }
        // The bar awaited until its deadline: the windows held for it are
        // placed without its room.
        if self.desktop.place_held_past_deadline(now_us) {
            self.want_frames(now_us);
        }
        self.desktop
            .remove_retired_globals(&self.display.handle(), now_us);
        // What the desktop's own changed -- the switcher's list shown, told
        // its component, a departed window come back -- is drawn in this
        // turn.
        self.want_frames(now_us);
        self.say_overdue(now_us);
        loop {
            let mut progressed = false;
            // A frame may lay the heads out anew: their number is read at
            // each step.
            let mut index = 0;
            while index < self.heads.len() {
                let head = &mut self.heads[index];
                if head
                    .waiting
                    .front()
                    .and_then(|waiting| waiting.at_us)
                    .is_some_and(|at| at <= now_us)
                    && let Some(waiting) = head.waiting.pop_front()
                {
                    self.present(index, waiting, now_us);
                    progressed = true;
                    index += 1;
                    continue;
                }
                // The clock's ready time, which its dispatch moves on, read
                // for a frame's record alone, while detail is asked for and
                // not withheld.
                let recorded = self.frames.is_detailed() && !self.records_withheld();
                let ready_us = if recorded {
                    self.heads[index].clock.ready_time()
                } else {
                    None
                };
                if !self.screen.is_busy(index)
                    && let Some(target) = self.heads[index].clock.due(now_us)
                {
                    // The screen's clock, the frames' own; where it cannot be
                    // read, the turn's time, which may be a little early.
                    let detail = recorded
                        .then(|| {
                            self.frames.detail(index, &target, ready_us, || {
                                self.screen.now_us().unwrap_or(now_us)
                            })
                        })
                        .flatten();
                    self.frame(index, target, detail, now_us)?;
                    // What the frame showed first is under the pointer now.
                    self.desktop.repick_if_stale(milliseconds(now_us));
                    progressed = true;
                }
                index += 1;
            }
            if !progressed {
                break;
            }
        }
        self.commit_cursors(now_us);
        self.blank_when_due(now_us);
        self.follow_darkness(now_us);
        self.desktop.send_pings(now_us);
        self.frames.advance(now_us);
        if let Some(lines) = self.frames.take_lines(false) {
            self.frame_records.push(lines);
        }
        self.flush();
        Ok(())
    }

    /// Commits the frames held for the blanks they were drawn for whose
    /// points have come ([`Screen::commit_held`]); a frame the device
    /// refuses for being another session's is dropped as one refused as
    /// it is drawn ([`Session::dropped_away`]).
    ///
    /// # Errors
    ///
    /// When the device refuses a frame otherwise, as when it refuses one
    /// drawn.
    fn commit_held_frames(&mut self, now_us: i64) -> Result<(), Error> {
        for index in 0..self.heads.len() {
            match self.screen.commit_held(index, now_us) {
                Ok(()) => {}
                Err(Error::Away) => self.held_dropped(index, now_us),
                Err(Error::ScanoutRefused) => self.scanout_refused(index, now_us),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// The frame the head at `index` held for its blank was dropped at
    /// `now_us`, the device another session's: taken out of the frames on
    /// their way -- it is the one drawn and not yet shown, one frame on its
    /// way to a head at a time (D-44 (1)) -- and dropped as a frame refused
    /// as it is drawn ([`Session::dropped_away`]).
    fn held_dropped(&mut self, index: usize, now_us: i64) {
        let waiting = &mut self.heads[index].waiting;
        let held = waiting
            .iter()
            .rposition(|waiting| waiting.drew != Drew::Nothing && waiting.at_us.is_none())
            .and_then(|position| waiting.remove(position));
        let (callbacks, feedback, first_frame) = held.map_or_else(Default::default, |mut held| {
            held.drew.unreported(&mut self.frames);
            (held.callbacks, held.feedback, held.first_frame)
        });
        self.dropped_away(index, callbacks, feedback, first_frame, now_us);
    }

    /// Commits the cursor planes whose moves' time has come -- after the
    /// frames, which carry the pointer where one is committed --, counts
    /// the moves shown, and where the screen gave its planes up, draws the
    /// pointer into the frames; where the device is another session's,
    /// draws nothing until it is back.
    fn commit_cursors(&mut self, now_us: i64) {
        // When each head's next frame is to be ready, by its dispatch and
        // the estimate of its drawing's duration, the GPU's included (D-7):
        // a frame ready after the latch leaves the move to the plane; before
        // the first measurement, no frame carries one. Not the clock's whole
        // estimate, whose blank and margin put a frame dispatched by it at
        // its presentation, after every latch (block cursorcarry).
        let frames: Vec<Option<i64>> = self
            .heads
            .iter()
            .map(|head| {
                let clock = &head.clock;
                Some(
                    clock
                        .ready_time()?
                        .saturating_add(clock.max_update_duration_us()?),
                )
            })
            .collect();
        match self.screen.commit_cursors(now_us, &frames) {
            Ok(on_planes) => {
                if !on_planes && self.desktop.is_cursor_on_planes() {
                    self.desktop.set_cursor_on_planes(Vec::new());
                    self.want_frames(now_us);
                }
            }
            Err(Error::Away) => self.screen.set_active(false),
            Err(error) => self.say_failure("the pointer could not be moved", &error),
        }
        for (to_commit_us, to_screen_us) in self.screen.take_cursor_measures() {
            self.statistics.record_pointer(to_commit_us, to_screen_us);
        }
        // A move left to a frame that did not take it went alone, at
        // whatever lead to its latch was left (decision 0289, amended
        // 2026-12-28): counted, and said in its head's next frame record.
        for (head, lead_us) in self.screen.take_cursor_leads() {
            self.statistics.record_pointer_alone(lead_us);
            self.frames.pointer_alone(head, lead_us);
        }
        self.said.append(&mut self.screen.take_said());
    }

    /// What a person can see follows the screen: every monitor blanked,
    /// or the session away from the front, hides every surface; lit, what
    /// was seen is seen again before the first frame
    /// ([`Desktop::darken`], [`Desktop::light`]).
    fn follow_darkness(&mut self, now_us: i64) {
        if self.in_front && !self.is_blanked() {
            self.desktop.light(now_us);
        } else {
            self.desktop.darken(now_us);
        }
    }

    /// Reads the page flips the device completed, and presents them.
    ///
    /// # Errors
    ///
    /// When the device's events cannot be read or a frame fails to draw.
    pub fn flipped(&mut self, now_us: i64) -> Result<(), Error> {
        for (index, flip) in self.screen.flips()? {
            let Some(head) = self.heads.get_mut(index) else {
                continue;
            };
            if let Some(waiting) = head
                .waiting
                .iter_mut()
                .find(|waiting| waiting.drew != Drew::Nothing && waiting.at_us.is_none())
            {
                waiting.at_us = Some(flip.time_us.min(now_us));
                waiting.sequence = Some(flip.sequence);
                let fault = timing::drawn(waiting, flip, &mut self.statistics);
                waiting.drew.fenced(flip.drawing);
                if head.drawing == DrawingSaid::Nothing {
                    self.said
                        .push(timing::timing_said(&head.name, flip.drawing));
                }
                if let Some(fault) = &fault
                    && head.drawing != DrawingSaid::Fault
                {
                    self.said.push((
                        Priority::Warning,
                        &COMPOSITOR_FRAME_FAULT,
                        format!("a frame of {} {fault}", head.name),
                    ));
                }
                head.drawing = if fault.is_some() {
                    DrawingSaid::Fault
                } else {
                    DrawingSaid::Timing
                };
            }
        }
        self.step(now_us)
    }

    /// Says, once a frame, of every head whose drawn frame has waited for
    /// its flip [`FLIP_OVERDUE_US`] or longer since its commit at `now_us`,
    /// that it waits:
    /// its GPU has not finished drawing it, or its display has not shown
    /// it, and nothing more is drawn on that head until then.
    fn say_overdue(&mut self, now_us: i64) {
        for head in &mut self.heads {
            for waiting in &mut head.waiting {
                if waiting.drew != Drew::Nothing
                    && waiting.at_us.is_none()
                    && !waiting.overdue_said
                    && now_us - waiting.committed_us >= FLIP_OVERDUE_US
                {
                    waiting.overdue_said = true;
                    self.said.push((
                        Priority::Warning,
                        &COMPOSITOR_FLIP_OVERDUE,
                        format!(
                            "a frame of {} has waited {} ms for its page flip: the GPU has \
                             not finished drawing it, or the display has not shown it; \
                             nothing more is drawn there until it has",
                            head.name,
                            (now_us - waiting.committed_us) / 1000
                        ),
                    ));
                }
            }
        }
    }

    /// Whether what says a monitor was plugged says one may have been
    /// ([`Screen::read_hot_plugs`]).
    pub fn read_hot_plugs(&mut self) -> bool {
        self.screen.read_hot_plugs()
    }

    /// Says that `what` failed, with `error` whole, and goes on.
    pub fn say_failure(&mut self, what: &str, error: &Error) {
        self.said.push((
            Priority::Warning,
            &COMPOSITOR_SCREEN_FAILURE,
            format!("{what}: {}", atomos_error::said(error)),
        ));
    }

    /// Reads the monitors again after a hot plug, and where the heads
    /// changed, lays them out anew: a head the screen kept keeps its clock
    /// and its frames, a head gone has its frames answered, and the
    /// desktop shows on the outputs as they are.
    ///
    /// # Errors
    ///
    /// When the screen cannot read its monitors or set their modes.
    pub fn hotplugged(&mut self, now_us: i64) -> Result<(), Error> {
        let changed = self.screen.rescan();
        self.said.append(&mut self.screen.take_said());
        if changed? {
            self.lay_out(now_us);
        }
        Ok(())
    }

    /// Lays the screen's heads out anew: a head the screen kept, by its
    /// serial, keeps its clock and its frames, a head gone has its frames
    /// answered now, a new one is given a clock, and the desktop shows on
    /// the outputs as they are; every head draws anew.
    fn lay_out(&mut self, now_us: i64) {
        let shown = self.screen.heads();
        let (heads, outputs, mut untold) = laid_out(&shown);
        self.said.append(&mut untold);
        self.frames.set_outputs(&shown, now_us);
        let old = std::mem::replace(&mut self.heads, heads);
        for mut gone in old {
            if let Some(kept) = self
                .heads
                .iter_mut()
                .find(|head| head.serial == gone.serial)
            {
                kept.clock = gone.clock;
                kept.waiting = gone.waiting;
                kept.lock_shown = gone.lock_shown;
                kept.drawing = gone.drawing;
                kept.drawn_alone = gone.drawn_alone;
                kept.shown_alone = gone.shown_alone;
                kept.before = gone.before;
                continue;
            }
            // Its monitor went before the frame was shown.
            self.never_shown(gone.waiting.drain(..), now_us);
        }
        self.desktop
            .set_outputs(&self.display.handle(), outputs, now_us);
        let kept: Vec<u64> = self.heads.iter().map(|head| head.serial).collect();
        self.wait_for_first_frames(|serial| kept.contains(&serial));
        self.desktop.attribution_laid_out(self.heads.len());
        // The pointer is placed on the heads as they are now.
        self.desktop.mark_cursor_changed();
        self.place_cursor(None);
        let names: Vec<String> = self.desktop.output_names();
        self.said.push((
            Priority::Notice,
            &COMPOSITOR_MONITORS_LAID_OUT,
            format!("the monitors are {}", names.join(", ")),
        ));
        self.want_frames(now_us);
        self.flush();
    }

    /// What the frame of the head at `index`, drawn or found unchanged at
    /// `now_us`, answers: the primary head paces the clients, and answers
    /// the frame callbacks of the surfaces a person sees at it, with what
    /// it found seen, and the presentation feedback; the others draw what
    /// changed. And whether the frame's latch applied a content update,
    /// which the next frame is to show.
    fn answered(&mut self, index: usize, outcome: Outcome, now_us: i64) -> Answered {
        let feedback = self.feedback_of(index);
        if index != 0 {
            self.desktop.attribute_frame(index, outcome, now_us);
            return Answered {
                callbacks: Vec::new(),
                feedback,
                first_shown: Vec::new(),
                applied: false,
            };
        }
        self.desktop.update_occlusion(now_us);
        self.desktop.attribute_frame(index, outcome, now_us);
        let callbacks = self.desktop.take_callbacks();
        // Latched: fifo barriers cleared, what waited applies ([`crate::desktop`]'s pacing).
        let applied = self.desktop.latched(now_us);
        Answered {
            callbacks,
            feedback,
            first_shown: self.first_shown_taken(),
            applied,
        }
    }

    /// Draws the frame of the head at `index` its clock dispatched at
    /// `now_us` for `target`, its record's `detail` read where detail is
    /// asked for.
    fn frame(
        &mut self,
        index: usize,
        target: Target,
        detail: Option<Detail>,
        now_us: i64,
    ) -> Result<(), Error> {
        // Stopping behind the handover frame, which the frame before drew
        // whole on this head: every frame after it would be the same
        // picture, and drawing one would hold the screen the session is to
        // give up (decision 0294). None is drawn.
        let concealed = self.stopping && self.heads[index].drawn_alone;
        // A lock waits for a frame drawn since it was accepted on every
        // head ([`Session::present`]).
        let locking = self.desktop.awaits_lock_frame();
        let interval_us = self.heads[index].clock.refresh_interval_us();
        // Animations and a capture's flash are drawn as they show when this
        // frame is presented.
        let presented_us = target.presentation_time_us.unwrap_or(now_us + interval_us);
        let frame = FrameTime {
            at_us: presented_us,
            before: self.heads[index].before,
        };
        self.desktop
            .set_frame_time(frame, self.heads[index].view.area());
        self.flash_for(index, frame);
        // What a client timed for this frame's presentation or before
        // applies now, to be drawn in it; the other heads draw it too.
        if index == 0 && self.desktop.release_for_frame(presented_us) && self.desktop.is_damaged() {
            self.redraw_heads(1, now_us);
        }
        let head = &self.heads[index];
        if concealed || (!head.dirty && !self.desktop.is_damaged()) {
            // None is drawn behind the handover frame.
            self.latched_unchanged(index, detail, false, !concealed, presented_us, now_us);
            return Ok(());
        }
        let view = head.view;
        // Locked since the last frame: this one is drawn into buffers that
        // never held the session's picture (decision 0293, rule 4).
        if self.desktop.take_renewal() {
            self.screen.renew();
        }
        let neutral = self.desktop.leaves_the_screen();
        // What the clients' buffers may take of the frame: one allowance
        // over every head's frames, by the time since the last.
        self.desktop.grant_reads(now_us, interval_us);
        let started_us = self.screen.now_us()?;
        let rendered = self.screen.render(
            index,
            &mut self.desktop,
            &view,
            interval_us,
            target.presentation_time_us,
        );
        let mode_set = self.screen.take_mode_set(index);
        let at_us = match rendered {
            Ok(Rendered::Shown(at_us)) => Some(at_us),
            Ok(Rendered::Flipping) => None,
            Ok(Rendered::Unchanged) => {
                // What changed was nothing the head shows: answered as a
                // frame with nothing new, which shows what a lock waits
                // for already.
                self.heads[index].dirty = false;
                self.latched_unchanged(index, detail, locking, true, presented_us, now_us);
                self.ask_recoloured(now_us);
                return Ok(());
            }
            Err(Error::Away) => {
                let feedback = self.feedback_of(index);
                self.dropped_away(index, Vec::new(), feedback, None, now_us);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        self.heads[index].drawn_alone = neutral;
        let done_us = self.screen.now_us()?;
        // What the latch applied is followed with the rest of the damage below.
        let answered = self.answered(index, Outcome::Drawn, now_us);
        let head = &mut self.heads[index];
        head.dirty = false;
        head.before = Before::Pending {
            predicted_us: presented_us,
        };
        head.clock.record_flip_time(done_us);
        self.render_us = Some(done_us - started_us);
        self.count_drawn(index, &view, neutral, done_us - started_us);
        let recorded = self.frames.drawn(index, started_us, done_us, detail);
        self.checked(index);
        let first_frame = self.first_frame_drawn(index);
        let feedback = Feedback {
            scanned_out: self.screen.scanned_out(index).is_some(),
            ..answered.feedback
        };
        let windows = self.observed_windows(view.area());
        self.heads[index].waiting.push_back(Waiting {
            callbacks: answered.callbacks,
            feedback,
            at_us,
            sequence: None,
            target_us: target.presentation_time_us.filter(|_| target.is_target),
            predicted_us: Some(presented_us),
            committed_us: now_us + (done_us - started_us),
            ready_us: done_us,
            overdue_said: false,
            drew: if neutral {
                Drew::HandoverAlone(recorded)
            } else {
                Drew::Content(recorded)
            },
            locking,
            // The question shows on the primary output: a frame of it,
            // drawn since the question showed, is one it was seen in.
            prompting: self.desktop.awaits_prompt_frame().filter(|_| index == 0),
            first_frame,
            windows,
            mode_set,
            first_shown: answered.first_shown,
        });
        self.follow_motion(index, now_us);
        self.said.append(&mut self.screen.take_said());
        if self.screen.take_heads_changed() {
            self.lay_out(now_us);
        }
        self.ask_recoloured(now_us);
        self.follow_damage(now_us);
        Ok(())
    }

    /// Asks a frame, drawn whole, of each head whose colours the screen came
    /// to map anew at a mode set ([`Screen::take_recoloured`]).
    fn ask_recoloured(&mut self, now_us: i64) {
        for recoloured in self.screen.take_recoloured() {
            if recoloured < self.heads.len() {
                self.want_drawn(recoloured, now_us);
            }
        }
    }

    /// What the frame just drawn on the head at `index`, of `view`, cost in
    /// `took_us`, counted: said where the session's detail is debug, toward
    /// the pace unless it drew the handover frame alone (`neutral`), in the
    /// frame statistics, and as a motion's frame where it shows one.
    fn count_drawn(&mut self, index: usize, view: &View, neutral: bool, took_us: i64) {
        let output = u64::from(view.size.width) * u64::from(view.size.height);
        let painted = self.screen.painted(index);
        if self.switched.diagnosing && !self.records_withheld() {
            self.diagnose_frame(index, took_us, &painted);
        }
        // A frame of the handover frame alone hides what it covers and
        // draws little: it tells nothing of the pace. One of a part of an
        // output tells a screen too slow alone (`Pace::judged`).
        // A frame shown from a client's buffer as it is was not drawn: it
        // tells nothing of the pace, nor of the drawing.
        let scanned = matches!(painted.scanout, Choice::Scanout { .. });
        if !neutral && !scanned {
            if painted.damaged >= output {
                self.desktop.pace_mut().record(took_us);
            } else {
                self.desktop.pace_mut().record_part(took_us);
            }
        }
        if !scanned {
            self.statistics
                .record_drawn(took_us, output, painted.damaged, painted.drawn);
        }
        self.statistics.record_told(output, painted.told_changed);
        self.statistics.record_scanout(painted.scanout);
        if self.desktop.take_motion_frame(view.area()) {
            self.statistics.record_motion_frame();
        }
    }

    /// Hands the desktop the capture's flash as the frame of the head at
    /// `index` shows it at `frame`: a flash starts in the first frame that
    /// draws it, and is counted, as the overview's passage is, by the
    /// primary head's frames; one that is over is let go.
    fn flash_for(&mut self, index: usize, frame: FrameTime) {
        if let Some(area) = self.flashing.take() {
            self.flash = Some(Flash::new(area));
        }
        if index == 0
            && let Some(flash) = &mut self.flash
        {
            flash.start(frame);
        }
        let flash = self
            .flash
            .and_then(|flash| Some((flash.area(), flash.colour(frame.at_us)?)));
        if flash.is_none() {
            self.flash = None;
        }
        self.desktop.set_flash(flash);
    }

    /// What a frame drawn left changing -- a frame to draw whole, a
    /// change made while it was drawn -- is every head's: one damage, read and cleared
    /// by whichever head draws first, asks each for its next frame. A frame
    /// that changed nothing asks for none: its answer may be due at once,
    /// and the heads would ask each other for frames of the same time
    /// without end.
    fn follow_damage(&mut self, now_us: i64) {
        if self.desktop.is_damaged() {
            self.want_frames(now_us);
        }
    }

    /// What moves on the head of `index` at its last frame -- the
    /// overview on its way, a window lifting, the switcher's component fading
    /// ([`Desktop::moving_areas`]) -- asks that head alone for its next
    /// frame, drawn anew: an animation asks for frames only where it is
    /// shown, as a Clutter timeline ticks its own stage's clock. A frame
    /// drawn asks as it is drawn, and its clock holds the next until it is
    /// shown; a frame that changed nothing asks once its time has come
    /// ([`Session::present`]), so that the next is one for the refresh
    /// after it, never a second frame for the same time. Each is asked
    /// ahead ([`FrameClock::schedule_update_ahead`]): due as the frame
    /// before it is shown, for the next blank, with the whole refresh to
    /// draw in -- what moves is drawn for the frame's presentation
    /// whenever it is dispatched, and a passage redraws what moves anew in
    /// every frame, the first after its start the costliest, where the
    /// estimate was measured on the light frames of a rest.
    fn follow_motion(&mut self, index: usize, now_us: i64) {
        let moving = self.desktop.moving_areas();
        let view = self.heads[index].view;
        if moving
            .iter()
            .any(|area| view.area().intersection(*area).is_some())
        {
            self.want_drawn(index, now_us);
            self.heads[index].clock.schedule_update_ahead(now_us);
        }
    }

    /// What the check found of the frame just drawn, where it is on:
    /// counted, and a difference said, with the next frame asked for, which
    /// the screen draws whole.
    fn checked(&mut self, index: usize) {
        let differing = match self.screen.check(index) {
            Check::Off => return,
            Check::Same => false,
            Check::Differs { pixels, within } => {
                self.said.push((
                    Priority::Error,
                    &COMPOSITOR_DAMAGE_DIFFERS,
                    format!(
                        "a frame drawn by its damage differs from it drawn whole in \
                         {pixels} pixel(s), within {within}: the next is drawn whole"
                    ),
                ));
                self.desktop.redraw();
                true
            }
        };
        self.statistics.record_checked(differing);
    }

    /// Whether a frame dispatched now goes without its record though
    /// records are asked for: while the session is locked or its lock is
    /// being engaged, and in a greeter's session ([`Keys::Greeter`]). Their
    /// frames follow the keys of a password -- each key redraws its dots --,
    /// and the times between them are a secret no record may keep
    /// (decision 0256).
    pub(super) fn records_withheld(&self) -> bool {
        self.desktop.is_locked()
            || self.desktop.awaits_lock_frame()
            || self.input.keys() == Keys::Greeter
    }

    /// Says the record of every frame drawn and still on its way as one
    /// whose presentation is not reported ([`FrameRecord::unreported`]), as
    /// detail is switched off, and takes its detail from it: said once, it
    /// is never said again as it is shown, whether detail is asked for
    /// anew by then or not.
    pub(super) fn frames_on_their_way_unreported(&mut self) {
        for head in &mut self.heads {
            for waiting in &mut head.waiting {
                waiting.drew.unreported(&mut self.frames);
            }
        }
    }

    /// The frame of the head at `index` drew nothing new ([`Session::unchanged`]);
    /// where `follows`, what its latch applied is drawn as a commit's is.
    fn latched_unchanged(
        &mut self,
        index: usize,
        detail: Option<Detail>,
        locking: bool,
        follows: bool,
        presented_us: i64,
        now_us: i64,
    ) {
        let applied = self.unchanged(index, detail, locking, presented_us, now_us);
        if applied && follows {
            self.follow_damage(now_us);
        }
    }

    /// A frame of the head at `index` with nothing new to draw: what it
    /// answers ([`Session::answered`]) -- its callbacks and its
    /// presentation feedback -- is answered at `presented_us`, the
    /// vertical blank it was for, and the head's clock is told it was not
    /// drawn; `locking` where it shows what a lock waits for already. Its
    /// record, where it holds `detail`, is said as one that changed
    /// nothing ([`FrameRecord::unchanged`]). Returns whether the frame's
    /// latch applied a content update, which the next frame is to show.
    ///
    /// Never within the turn that made it: a late clock names a blank
    /// that is `now_us` already, and a frame answered at once asks at once
    /// for what still moves ([`Session::follow_motion`]) -- a frame for the
    /// same time, the same picture, again, without end, where a passage
    /// moves by less than a pixel shows (the handover frame's fade at its
    /// ends). Answered at the next turn, the next frame is one of a later
    /// time.
    fn unchanged(
        &mut self,
        index: usize,
        detail: Option<Detail>,
        locking: bool,
        presented_us: i64,
        now_us: i64,
    ) -> bool {
        let answered = self.answered(index, Outcome::Unchanged, now_us);
        let applied = answered.applied;
        self.statistics.record_unchanged();
        self.frames.unchanged(index, detail);
        let head = &mut self.heads[index];
        head.before = Before::Unchanged;
        head.clock.notify_discarded(now_us);
        head.waiting.push_back(Waiting {
            callbacks: answered.callbacks,
            feedback: answered.feedback,
            at_us: Some(presented_us.max(now_us.saturating_add(1))),
            sequence: None,
            target_us: None,
            predicted_us: None,
            committed_us: now_us,
            ready_us: 0,
            overdue_said: false,
            drew: Drew::Nothing,
            locking,
            prompting: None,
            first_frame: None,
            windows: Vec::new(),
            mode_set: false,
            first_shown: answered.first_shown,
        });
        applied
    }

    /// logind took the device before it said the session left the front:
    /// the frame of the head at `index` is dropped -- refused as it was
    /// drawn, or held for its blank -- and nothing of it is shown: its
    /// presentation `feedback` is told so, and where it was the first to
    /// show the kiosk's program since it connected (`first_frame`), the next
    /// frame that shows it is said in its place. Its frame callbacks are
    /// answered when the session is in front again: those of a frame
    /// refused as it was drawn stay held by the desktop, and the first frame
    /// shown then answers those of what it shows; a frame held for its blank
    /// took its own (`callbacks`), which wait with it. Nothing is drawn
    /// until the session is back.
    fn dropped_away(
        &mut self,
        index: usize,
        callbacks: Vec<WlCallback>,
        feedback: Feedback,
        first_frame: Option<i64>,
        now_us: i64,
    ) {
        self.screen.set_active(false);
        if first_frame.is_some()
            && let Some(connected) = self.kiosk_client.as_mut()
        {
            connected.shown = false;
        }
        // Nothing of the frame is shown: its content never was.
        feedback.discarded();
        let head = &mut self.heads[index];
        head.before = Before::Unchanged;
        head.clock.notify_discarded(now_us);
        head.waiting.push_back(Waiting {
            callbacks,
            feedback: Feedback::default(),
            at_us: None,
            sequence: None,
            target_us: None,
            predicted_us: None,
            committed_us: now_us,
            ready_us: 0,
            overdue_said: false,
            drew: Drew::Nothing,
            locking: false,
            prompting: None,
            first_frame: None,
            windows: Vec::new(),
            mode_set: false,
            first_shown: Vec::new(),
        });
        self.said.push((
            Priority::Notice,
            &COMPOSITOR_FRAME_DROPPED,
            String::from("a frame was dropped: the screen is another session's now"),
        ));
    }

    /// When the kiosk's program connected, where the frame just drawn on
    /// the head at `head` is the first since to show a window of its: a
    /// frame of the primary, which the program fills, and not of another
    /// head, which shows only the background.
    fn first_frame_drawn(&mut self, head: usize) -> Option<i64> {
        let connected = self
            .kiosk_client
            .as_mut()
            .filter(|connected| head == 0 && !connected.shown)?;
        connected.shown = self.desktop.windows().iter().any(|window| {
            window.location.is_some()
                && window
                    .toplevel
                    .wl_surface()
                    .client()
                    .is_some_and(|of| of.id() == connected.client)
        });
        connected.shown.then_some(connected.since_us)
    }

    fn present(&mut self, index: usize, waiting: Waiting, now_us: i64) {
        let at_us = waiting.at_us.unwrap_or(now_us);
        self.observed_presented(&waiting.windows, at_us);
        if let Some(connected_us) = waiting.first_frame {
            self.said.push((
                Priority::Info,
                &COMPOSITOR_KIOSK_FIRST_FRAME,
                format!(
                    "the kiosk's program showed its first frame, {} ms after it connected",
                    (at_us - connected_us) / 1000
                ),
            ));
        }
        self.first_shown_presented(&waiting.first_shown, at_us);
        let time = callback_time(at_us);
        for callback in waiting.callbacks {
            callback.done(time);
        }
        let interval_ns = self.heads[index]
            .clock
            .refresh_interval_us()
            .saturating_mul(1000);
        // Only the primary head's frames carry feedback: its output is the
        // one they were shown on.
        let presented = Presented {
            time: Duration::from_micros(u64::try_from(at_us).unwrap_or(0)),
            refresh: u32::try_from(interval_ns).map_or(Refresh::Unknown, Refresh::Fixed),
            sequence: waiting.sequence.unwrap_or(0),
            // A time a page flip's event said is the kernel's, taken at the
            // retrace the flip completed in; any other is the frame clock's
            // prediction.
            flags: if waiting.sequence.is_some() {
                Kind::VSYNC | Kind::HW_CLOCK | Kind::HW_COMPLETION
            } else {
                Kind::empty()
            },
        };
        let output = self.desktop.primary_output();
        let scanned_out = waiting.feedback.scanned_out;
        waiting.feedback.presented(output, &presented);
        if waiting.drew != Drew::Nothing {
            self.heads[index].shown_alone = matches!(waiting.drew, Drew::HandoverAlone(_));
            let shown = self.heads[index].serial;
            self.wait_for_first_frames(|serial| serial != shown);
        }
        let head = &mut self.heads[index];
        if let Some(predicted_us) = waiting.predicted_us
            && head.before == (Before::Pending { predicted_us })
        {
            head.before = Before::Presented(PresentationTime {
                predicted_us,
                at_us,
            });
        }
        // A lock is told `locked`, and the session's own lock shown, once
        // every head shows a frame drawn for it: a monitor still showing
        // the session would betray it (SE-20). A frame drawn while no lock
        // waited takes the mark away, so that a mark held across an unlock
        // never counts for the next lock: the monitor shows what that frame
        // drew. A frame that drew nothing leaves the mark as it was, the
        // monitor showing what it showed, unless it was for the lock.
        if waiting.locking || waiting.drew != Drew::Nothing {
            self.heads[index].lock_shown = waiting.locking;
        }
        if waiting.locking && self.heads.iter().all(|head| head.lock_shown) {
            for head in &mut self.heads {
                head.lock_shown = false;
            }
            if self.desktop.lock_frame_presented() {
                self.lock_shown(now_us);
            }
        }
        // A question takes the keyboard once a frame that shows it was
        // presented: what was typed before it could be seen never reaches
        // it (roadmap M22.227).
        if let Some(showing) = waiting.prompting {
            self.desktop.prompt_frame_presented(showing);
        }
        if let Drew::Content(drawn) | Drew::HandoverAlone(drawn) = waiting.drew {
            let clock = &mut self.heads[index].clock;
            let refresh_us = clock.refresh_interval_us();
            let late = waiting
                .target_us
                .is_some_and(|target_us| is_late(target_us, at_us, refresh_us));
            self.statistics.record_presented(late);
            self.frames.presented(
                index,
                &Shown {
                    drawn,
                    at_us,
                    finished_us: waiting.ready_us.max(drawn.committed_us),
                    sequence: waiting.sequence,
                    zero_copy: scanned_out,
                },
                now_us,
            );
            let clock = &mut self.heads[index].clock;
            clock.notify_presented(
                &Presentation {
                    time_us: at_us,
                    vsync: true,
                    kms_ready_time_us: waiting.ready_us,
                    mode_set: waiting.mode_set,
                    zero_copy: scanned_out,
                    ..Presentation::default()
                },
                now_us,
            );
        }
        // A frame that changed nothing asks, now that its time has come,
        // for what still moves ([`Session::follow_motion`]).
        if waiting.drew == Drew::Nothing {
            self.follow_motion(index, now_us);
        }
        // A flash that shows asks for the frames that ease it out.
        if self.flash.is_some() {
            self.want_flash_frames(now_us);
        }
    }

    /// Asks every head for a frame that draws the flash as it shows then:
    /// it may lie across several.
    fn want_flash_frames(&mut self, now_us: i64) {
        self.redraw_heads(0, now_us);
    }
}

/// How long a session that asked logind for a switch waits, its screen
/// let go, for logind to say it left the front, in microseconds, before it
/// asks logind whether it still has the session in front: a switch takes
/// logind a few milliseconds -- the devices paused, the console switched --
/// and a kernel that keeps the consoles where they are (`VT_LOCKSWITCH`)
/// never makes it.
pub const SWITCH_WAIT_US: i64 = 2_000_000;

/// The longest a frame takes where the software rasteriser draws a whole
/// screen, with a margin, in microseconds: 0.69 to 1.02 s measured on the
/// reference VM's virtio-vga at 1280x800 with the session's apps open, on
/// loaded build machines (decision 0294).
pub const SLOW_FRAME_US: i64 = 1_500_000;

/// The longest a session asked to stop takes to give the screen up, in
/// microseconds: the handover frame's concealing
/// ([`crate::desktop::handover::PASSAGE_US`]), which starts at the frame
/// after it was asked and ends at the first frame past its time, so two
/// frames beyond it at most, each as slow as [`SLOW_FRAME_US`] -- so that a
/// stop on a machine without a GPU still ends with the handover frame alone
/// on the screen, which it leaves there (decision 0294). On a GPU the
/// concealing ends within the passage and a frame.
///
/// The bound is read at the session's turns, and a frame being drawn holds
/// the turn: the session gives up at the first turn past the bound, and a
/// frame begun before it is still presented after it, so the screen can
/// show the concealing end up to a frame -- [`SLOW_FRAME_US`] at most
/// under the software rasteriser -- later than the bound. The desktop
/// image's logout on build13 on 2026-12-24, with the passage judged by too
/// few whole frames, said it gave up 3.75 s after the stop, and its frame
/// in progress showed the content concealed at about 4.0 s.
pub const STOP_BOUND_US: i64 = crate::desktop::handover::PASSAGE_US + 2 * SLOW_FRAME_US;

/// The fields of the entry of a client `dropped`: the bound it passed
/// ([`BOUND`]) and, where the kernel said it, its process, `pid`
/// ([`CLIENT_PID`]), each technical.
fn disconnection(dropped: &clients::Dropped, pid: Option<&str>) -> Vec<Field> {
    let mut fields = vec![Field::new(BOUND, &Technical(dropped.word()))];
    if let Some(pid) = pid {
        fields.push(Field::new(CLIENT_PID, &Technical(pid)));
    }
    fields
}

#[cfg(test)]
mod tests;
