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
//! each call that queues events of the reader's own ([`Devices`]).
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
//! seat no more.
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
//! A greeter's session ([`Session::start_greeter`]) serves one client, the
//! greeter it started on a socket it connected itself, and ends with it: its
//! loop has no listening socket at all ([`event_loop`] makes none; only
//! [`listen`] adds one, which greeter mode never calls).

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Debug;
use std::io;
use std::mem;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use atomos_event_loop::{
    EventLoop, Generic, LoopHandle, Ping, PostAction, RegistrationToken, Signals,
};
use atomos_graphics::{Readbacks, Rect, Renderer, Ticket};
use atomos_journal::Priority;
use atomos_syscall::process::ChildStatus;
use atomos_syscall::sync_file;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_wayland::access::{ClientAccess, SandboxIdentity};
use atomos_wayland::clients::machine::Machine;
use atomos_wayland::clients::{self, Clients};
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size, Transform};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::presentation::{self, Presented, Refresh};
use atomos_wayland::seat::KeymapFile;
use atomos_wayland::security_context::{ContextAccepted, ContextListenerSource};
use atomos_wayland::socket::{Accepted, ListeningSocketSource};
use atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback::{
    Kind, WpPresentationFeedback,
};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_callback::WlCallback;
use atomos_wayland_protocols::{InteriorNul, WireString};
use wayland_server::backend::ClientId;
use wayland_server::{Display, Resource as _};

use crate::capture::{self, Asked, Delivery, Flash, Picture};
use crate::compose::Check;
use crate::cursor;
use crate::desktop::handover::Pace;
use crate::desktop::{Before, Desktop, FrameTime, PresentationTime};
use crate::firmware_logo::{self, Logo};
use crate::frame_clock::{FrameClock, Presentation, Target};
use crate::input::bindings::Keys;
use crate::input::keyboard::{Keyboard, Leds};
use crate::input::libinput::Context;
use crate::input::{self, Devices, Event, Input, Request, milliseconds};
use crate::kiosk::{Blanking, Heard, Kiosk};
use crate::kms;
use crate::lock_record::Record;
use crate::logind::{self, Change, DeviceNumber, Logind, Pausing};
use crate::monitor::Scale;
use crate::scene::Painted;
use crate::shell::greeter::{Ended, Greeter};
use crate::shell::{self, supervisor::Started, supervisor::Supervisor};
use crate::statistics::{Statistics, is_late};
use crate::time::{callback_time, now_us};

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

/// A page flip completed: when, in microseconds of `CLOCK_MONOTONIC`, and
/// the output's vertical retrace counter at it, as the kernel's event says,
/// and when the frame's drawing finished, as its buffer's fences say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flip {
    /// When the frame turned into light.
    pub time_us: i64,
    /// The output's vertical retrace counter at that time.
    pub sequence: u64,
    /// What the fences of the frame's buffer said once it was shown.
    pub drawing: Drawing,
}

/// What the fences of a frame's buffer -- its writers', the GPU drawing
/// it -- said once its page flip completed: when the drawing finished,
/// which the frame clock counts in an update's duration as Mutter counts
/// the time its frame's fence signalled (`kms_ready_time_us`). A display
/// waits for those fences before it latches the buffer, so a frame whose
/// drawing ends after the vertical blank it was meant for is shown a
/// refresh later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drawing {
    /// Nothing says: the buffer could not be shared or its fences not
    /// asked, and its drawing is taken to have ended when its commit was
    /// made. (A buffer no device wrote -- the processor drew it -- has the
    /// kernel's stub fence, signalled for good: [`Drawing::Finished`] at a
    /// time before its commit.)
    Unknown,
    /// Finished at this time, in microseconds of `CLOCK_MONOTONIC`.
    Finished(i64),
    /// Not finished when it was shown, or finished only after: the device
    /// showed the buffer without waiting for its fences, and may have
    /// shown it half drawn.
    Unfinished,
    /// The GPU failed it -- its driver reset a GPU that hung, or cancelled
    /// the work -- with this error number: what it shows is undefined.
    Failed(Errno),
}

impl Drawing {
    /// What a sync file of the buffer's fences said, or the error of its
    /// asking ([`atomos_syscall::sync_file::state`]): one that cannot be
    /// asked says nothing.
    #[must_use]
    pub fn of_fences(state: Result<sync_file::State, Errno>) -> Self {
        match state {
            // Microseconds of a `u64` of nanoseconds always fit an `i64`.
            Ok(sync_file::State::Signalled { at_ns }) => {
                Self::Finished(i64::try_from(at_ns / 1000).unwrap_or(i64::MAX))
            }
            Ok(sync_file::State::Pending) => Self::Unfinished,
            Ok(sync_file::State::Failed(error)) => Self::Failed(error),
            Err(_) => Self::Unknown,
        }
    }
}

/// How long a frame drawn may wait for its page flip before the session
/// says so, in microseconds: sixty refreshes at 60 Hz. A GPU whose work
/// never ends holds its head's frame until its driver resets it -- i915's
/// heartbeat in a few seconds, the GPU scheduler's job timeout in ten --,
/// and nothing more is drawn on the head meanwhile; the frame clock's
/// estimate is bounded apart from it, by three refreshes.
pub const FLIP_OVERDUE_US: i64 = 1_000_000;

/// One monitor of a screen, as the session shows it: an output to
/// clients, a frame clock of its own, an area of the desktop.
#[derive(Debug, Clone, PartialEq)]
pub struct Head {
    /// Its name, unique among the screen's heads: the connector's, `eDP-1`,
    /// or `HEADLESS-1`.
    pub name: String,
    /// What it is, for a person: `Built-in display`, a monitor's name.
    pub description: String,
    /// Its maker.
    pub make: String,
    /// Its model.
    pub model: String,
    /// Its size in millimetres, nought where unknown.
    pub size_millimetres: (u32, u32),
    /// The size of its mode, in pixels.
    pub size: atomos_graphics::Size,
    /// Its refresh rate, in millihertz.
    pub refresh_millihertz: u32,
    /// How long its vertical blank lasts, in microseconds: the frame
    /// clock's deadlines end where it begins. 0 where there is none.
    pub vblank_duration_us: i64,
    /// The scale chosen for it (`crate::monitor`): said, and shown at 1
    /// until the scene is drawn scaled (roadmap M22.9).
    pub scale: Scale,
    /// The screen's number for it: the same for as long as the screen
    /// goes on showing it, a new one where it was set anew. The session
    /// keeps a head's clock and its frames on their way only while its
    /// number stays.
    pub serial: u64,
}

/// What a session draws on: the headless screen
/// ([`crate::headless::Headless`]) or a DRM device's monitors
/// ([`crate::kms::Kms`]), each a [`Head`] the session gives a frame clock.
pub trait Screen: Debug {
    /// Now on the clock the screen's frames count in: when one was drawn,
    /// and at which vertical blank it is shown ([`crate::time::Clock`]).
    /// The session reads the time of a frame from it alone.
    ///
    /// # Errors
    ///
    /// Where the clock cannot be read.
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno>;

    /// The heads, in the order the desktop lays them out from the left:
    /// the first is the primary, which answers the clients' frame
    /// callbacks. Never none.
    fn heads(&self) -> Vec<Head>;

    /// The renderer it draws with: what a capture draws its picture with
    /// too ([`Session::capture`]).
    fn renderer(&mut self) -> &mut Renderer;

    /// Draws what of `area` of `desktop`'s logical space changed since the
    /// frame the buffer of the head at `head` holds, whose refresh lasts
    /// `interval_us`, and hands it to the display; a frame that changed
    /// nothing on the head is neither drawn nor handed on (rules R22.29).
    ///
    /// # Errors
    ///
    /// [`Error::Away`] when the device is another session's now, which
    /// drops the frame; any other when the renderer or the device fails.
    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        area: Rectangle<Logical>,
        interval_us: i64,
    ) -> Result<Rendered, Error>;

    /// What the last frame drawn on the head at `head` drew.
    fn painted(&self, head: usize) -> Painted {
        let _ = head;
        Painted::default()
    }

    /// Whether the head at `head` cannot take a frame now: one waits for
    /// its flip, or the screen is away or off ([`Screen::blank`]).
    fn is_busy(&self, head: usize) -> bool {
        let _ = head;
        false
    }

    /// The flips completed since the last call, each by its head's place.
    ///
    /// # Errors
    ///
    /// When the device's events cannot be read.
    fn flips(&mut self) -> Result<Vec<(usize, Flip)>, Error> {
        Ok(Vec::new())
    }

    /// The session left the front (`false`) or came back to it: the screen
    /// draws nothing while it is away, and a screen on a device another
    /// session's compositor may read lets go of everything that held the
    /// session's picture as it leaves (decision 0293, rule 3). A screen of
    /// no seat is always in front.
    fn set_active(&mut self, active: bool) {
        let _ = active;
    }

    /// The screen locks: the frames from now on are drawn into buffers
    /// that never held the session's picture, and the ones that did are let
    /// go as the frames drawn locked replace them (decision 0293, rule 4),
    /// the pointer's buffers on its cursor planes among them, which keep
    /// where the pointer is. A screen whose buffers no other process can
    /// reach has nothing to renew.
    fn renew(&mut self) {}

    /// Draws every head whole at its next frame: what their buffers hold is
    /// not what the last frames drew -- the session in front meanwhile
    /// drew there -- or is to be measured drawn whole.
    fn invalidate(&mut self) {}

    /// Switches the check of every frame drawn on or off
    /// ([`crate::compose`]).
    fn set_checking(&mut self, on: bool) {
        let _ = on;
    }

    /// What the check found of the last frame drawn on the head at
    /// `head`.
    fn check(&self, head: usize) -> Check {
        let _ = head;
        Check::Off
    }

    /// Reads what says a monitor was plugged: whether one may have been,
    /// and the monitors are to be read again.
    fn read_hot_plugs(&mut self) -> bool {
        false
    }

    /// Reads the monitors again, after a hot plug: whether the heads
    /// changed, and the session must lay them out anew.
    ///
    /// # Errors
    ///
    /// When the device cannot be read or a mode cannot be set.
    fn rescan(&mut self) -> Result<bool, Error> {
        Ok(false)
    }

    /// The lines the screen said since the last call, taken.
    fn take_said(&mut self) -> Vec<(Priority, String)> {
        Vec::new()
    }

    /// Every monitor turned off for want of input: until
    /// [`Screen::unblank`] nothing is drawn, and [`Screen::is_busy`] says
    /// so of every head.
    ///
    /// # Errors
    ///
    /// When the device refuses to turn them off; [`Error::Away`] when it is
    /// another session's now.
    fn blank(&mut self) -> Result<(), Error>;

    /// Every monitor turned on again: the next frames draw them whole.
    fn unblank(&mut self);
    /// Shows the pointer's image of `desktop` on the cursor planes of the
    /// heads showing `areas` (in the order of [`Screen::heads`]), moved by
    /// an input at `input_us` where one moved it: whether the planes show
    /// it, so that no frame draws it. A screen without them shows it in
    /// the frames.
    fn place_cursor(
        &mut self,
        desktop: &mut Desktop,
        areas: &[Rectangle<Logical>],
        input_us: Option<i64>,
    ) -> bool {
        let _ = (desktop, areas, input_us);
        false
    }

    /// When a cursor plane is next to be committed alone, in microseconds:
    /// a move waiting for its point before the blank that latches it.
    fn cursor_deadline(&self) -> Option<i64> {
        None
    }

    /// Commits the cursor planes whose moves' time has come at `now_us`,
    /// leaving each to its head's next frame where that is ready at
    /// `frames` -- by the head's place -- before the blank that latches
    /// the move: whether the planes still show the pointer, which a device
    /// that refused them no longer does.
    ///
    /// # Errors
    ///
    /// [`Error::Away`] when the device is another session's now.
    fn commit_cursors(&mut self, now_us: i64, frames: &[Option<i64>]) -> Result<bool, Error> {
        let _ = (now_us, frames);
        Ok(false)
    }

    /// The pointer's moves shown on its plane since the last call, each
    /// from its input to its commit and to the screen -- the first pixel
    /// after the blank that latched it --, in microseconds.
    fn take_cursor_measures(&mut self) -> Vec<(i64, i64)> {
        Vec::new()
    }

    /// Whether the screen gave up heads of its own since the last call --
    /// a configuration the device refused, shown without them -- and the
    /// session must lay them out anew.
    fn take_heads_changed(&mut self) -> bool {
        false
    }

    /// Leaves the frame on the screen there past the compositor's end, for
    /// the screen's next holder to take over (decision 0294): asked once, as
    /// the session stops, and only while that frame is the handover frame
    /// alone. A screen whose frames are nobody else's to take over leaves
    /// nothing.
    ///
    /// # Errors
    ///
    /// When the device refuses to leave it.
    fn leave_shown(&mut self) -> Result<(), Error> {
        Ok(())
    }

    /// Adds the screen's own sources to the session's loop: the device
    /// whose readiness says a flip completed, and what says a monitor was
    /// plugged, where there are.
    ///
    /// # Errors
    ///
    /// When a source cannot be added.
    fn register<T: Screen + 'static>(&self, handle: &LoopHandle<Session<T>>) -> Result<(), Error> {
        let _ = handle;
        Ok(())
    }
}

/// What became of a frame a screen was asked to draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rendered {
    /// Drawn, and shown at this time, in microseconds of `CLOCK_MONOTONIC`.
    Shown(i64),
    /// Drawn and handed to the display: a page flip will say when it is
    /// shown ([`Screen::flips`]).
    Flipping,
    /// Nothing on the output changed: nothing was drawn or handed on, and
    /// what is shown stays.
    Unchanged,
}

/// Why the session could not start or go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The Wayland display could not be made.
    #[error("the Wayland display could not be made")]
    Display(#[from] wayland_server::backend::InitError),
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
    feedback: Vec<WpPresentationFeedback>,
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
    /// a mode set first, at its first frame, among it.
    committed_us: i64,
    /// When the update was ready for the display: its commit, and, once
    /// its flip said so, the end of its drawing on the GPU instead -- the
    /// frame clock's `kms_ready_time_us`, which it takes the later of and
    /// the commit's; nought for a frame not drawn.
    ready_us: i64,
    /// Whether the session said the frame is overdue ([`FLIP_OVERDUE_US`]).
    overdue_said: bool,
    /// What it drew.
    drew: Drew,
    /// Whether a lock waited for this frame to be shown.
    locking: bool,
    /// When the kiosk's program connected, where this frame is the first
    /// that shows it since.
    first_frame: Option<i64>,
}

/// What a frame drew.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Drew {
    /// Nothing: it waits for the vertical blank it was for.
    Nothing,
    /// The session's content.
    Content,
    /// The handover frame alone, covering all content: the one frame that
    /// may be left on the screen (decision 0294).
    HandoverAlone,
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

/// The seat a session on a screen has: its session in logind, and the
/// devices read through it.
#[derive(Debug)]
pub struct Seat {
    /// The session in logind, shared with the devices, which it opens.
    logind: Rc<RefCell<Logind>>,
    /// The devices.
    devices: Box<dyn Devices>,
}

impl Seat {
    /// The seat of the session `logind` controls, its input devices read
    /// through libinput.
    ///
    /// # Errors
    ///
    /// When libinput cannot take the seat.
    pub fn new(logind: Logind) -> Result<Self, Error> {
        let seat = logind.seat().to_owned();
        let logind = Rc::new(RefCell::new(logind));
        let devices = Context::new(Rc::clone(&logind), &seat)?;
        Ok(Self {
            logind,
            devices: Box::new(devices),
        })
    }

    /// The seat of the session `logind` controls, its input devices read
    /// by `devices`.
    #[must_use]
    pub fn with_devices(logind: Logind, devices: impl Devices + 'static) -> Self {
        Self {
            logind: Rc::new(RefCell::new(logind)),
            devices: Box::new(devices),
        }
    }

    /// The device at `path`, opened by logind for the session, and its
    /// number.
    ///
    /// # Errors
    ///
    /// When logind does not hand it over.
    pub fn take_device(&self, path: &Path) -> Result<(OwnedFd, DeviceNumber), Error> {
        Ok(self.logind.borrow_mut().take_device(path)?)
    }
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
    area: Rectangle<Logical>,
    dirty: bool,
    /// Whether a frame drawn for a lock that waits was shown on it: the
    /// lock is told `locked` once every head's was.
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
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent facts, no state machine: whether it stops, is in \
              front of its seat, checks every frame, and a shell's component ended"
)]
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
    /// How fast the screen draws a whole output: whether the concealing
    /// at a stop is seen as a fade.
    pace: Pace,
    statistics: Statistics,
    checking: bool,
    said: Vec<(Priority, String)>,
    stopping: bool,
    /// When the session began giving the screen up, asked to stop: the
    /// handover frame conceals the content from then on, within
    /// [`STOP_BOUND_US`].
    stop_asked_us: Option<i64>,
    in_front: bool,
    leds: Leds,
    shell: Option<Supervisor>,
    /// The pidfds of the shell's components started since the loop last
    /// took them ([`turn`]), each to be watched until it becomes readable.
    started_components: Vec<Rc<OwnedFd>>,
    /// Whether a component's pidfd became readable since the components
    /// were last reaped: they are, in the turn's [`Session::advance`].
    component_ended: bool,
    /// The area of the last capture, whose flash the next frame starts.
    flashing: Option<Rect>,
    /// The last capture's flash, while it shows.
    flash: Option<Flash>,
    /// When the last capture was taken.
    captured_us: Option<i64>,
    /// The renderer's read backs: every capture's pixels come through
    /// them.
    readbacks: Readbacks,
    /// The captures whose pixels the GPU has still to finish: the area
    /// each is of, and where its picture goes.
    capturing: BTreeMap<Ticket, (Rect, Delivery)>,
    /// A kiosk's blanking of the screen, where it blanks.
    blanking: Option<Blanking>,
    /// The kiosk's program's connection, while it is connected.
    kiosk_client: Option<Connected>,
    /// Until when the session waits for logind to say it left the front,
    /// after logind accepted a switch it asked: then, still in front, it
    /// draws its screen again ([`SWITCH_WAIT_US`]).
    switching_until_us: Option<i64>,
    /// The greeter, while it runs: a greeter's session's one client.
    greeter: Option<Greeter>,
    /// How the greeter ended, once it has: the session stops with it.
    greeter_ended: Option<Ended>,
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
    /// When the Wayland display, the keymap's file, the clients' deadline
    /// or the read backs' thread cannot be made, or the seat's devices
    /// cannot be read.
    pub fn new(mut screen: S, keyboard: Keyboard, seat: Option<Seat>) -> Result<Self, Error> {
        let display = Display::<Desktop>::new()?;
        let readbacks = Readbacks::new(screen.renderer())?;
        let (heads, outputs, untold) = laid_out(&screen.heads());
        let keymap = KeymapFile::new(keyboard.keymap_text()).map_err(Error::Keymap)?;
        let desktop = Desktop::new(&display.handle(), outputs, keymap, cursor::load());
        let mut session = Self {
            display,
            clients: Clients::new()?,
            desktop,
            input: Input::new(keyboard),
            seat,
            heads,
            screen,
            render_us: None,
            pace: Pace::default(),
            statistics: Statistics::new(),
            checking: false,
            said: untold,
            stopping: false,
            stop_asked_us: None,
            in_front: true,
            leds: Leds::default(),
            shell: None,
            started_components: Vec::new(),
            component_ended: false,
            flashing: None,
            flash: None,
            captured_us: None,
            readbacks,
            capturing: BTreeMap::new(),
            blanking: None,
            kiosk_client: None,
            switching_until_us: None,
            greeter: None,
            greeter_ended: None,
        };
        session.take_seat(session.now_us()?)?;
        Ok(session)
    }

    /// Serves `zwp_linux_dmabuf_v1` with every format and modifier the
    /// screen's renderer imports ([`Desktop::serve_dmabuf`]): what a
    /// compositor serving clients does before its first client comes.
    /// Returns the line that says what is served.
    pub fn serve_dmabuf(&mut self) -> (Priority, String) {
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
            self.said.push((
                Priority::Notice,
                String::from("the session starts away from the front"),
            ));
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

    /// Whether the session was asked to stop.
    #[must_use]
    pub const fn is_stopping(&self) -> bool {
        self.stopping
    }

    /// Asks the session to stop, as `who` did: it stops once it may
    /// ([`Session::may_stop`]).
    pub fn ask_to_stop(&mut self, who: &str) {
        self.stopping = true;
        self.said
            .push((Priority::Notice, format!("stopping, as {who} asked")));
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
    /// draws where the compositor `awaits_a_client` of its own. `None` is a
    /// screen nobody handed over -- the headless one --, left as it is.
    /// What was read is said.
    pub fn take_screen_from(
        &mut self,
        firmware: Option<&Path>,
        awaits_a_client: bool,
        now_us: i64,
    ) {
        let Some(directory) = firmware else {
            return;
        };
        let logo = match firmware_logo::read(directory) {
            Ok(Some(logo)) => {
                self.said.push((
                    Priority::Info,
                    format!(
                        "the firmware's logo, {}x{} at {},{}, is the handover frame's",
                        logo.image.width, logo.image.height, logo.x, logo.y
                    ),
                ));
                Some(logo)
            }
            Ok(None) => {
                self.said.push((
                    Priority::Info,
                    String::from("the firmware describes no logo: the handover frame is black"),
                ));
                None
            }
            Err(error) => {
                self.said.push((
                    Priority::Warning,
                    format!(
                        "the firmware's logo is not drawn: {}",
                        atomos_error::said(&error)
                    ),
                ));
                None
            }
        };
        self.take_screen(logo, awaits_a_client, now_us);
    }

    /// Whether the session, asked to stop, may stop at `now_us`: once the
    /// handover frame conceals the content and every head's last frame is
    /// on the screen -- at once where the screen was never handed over, or
    /// the session is away from the front, where nothing is drawn --, or
    /// [`STOP_BOUND_US`] after it was asked, however far the concealing
    /// got, which it says. The first call after the session was asked
    /// starts the concealing, through the passage or at once by the
    /// screen's pace ([`Desktop::conceal`]).
    pub fn may_stop(&mut self, now_us: i64) -> bool {
        if !self.stopping {
            return false;
        }
        let asked = if let Some(asked) = self.stop_asked_us {
            asked
        } else {
            self.desktop.conceal(&self.pace);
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
    /// the next master can read the frame. Said whether it was left, where
    /// it was asked.
    pub fn give_up_screen(&mut self) {
        if !(self.in_front
            && self.heads.iter().all(|head| head.shown_alone)
            && (0..self.heads.len()).all(|index| !self.screen.is_busy(index)))
        {
            return;
        }
        let said = match self.screen.leave_shown() {
            Ok(()) => (
                Priority::Info,
                "the handover frame is left on the screen for its next holder".to_owned(),
            ),
            Err(error) => (
                Priority::Warning,
                format!(
                    "cannot leave the handover frame on the screen: {}",
                    atomos_error::said(&error)
                ),
            ),
        };
        self.said.push(said);
    }

    /// Whether the session is in front of its seat: always, without one.
    #[must_use]
    pub const fn is_in_front(&self) -> bool {
        self.in_front
    }

    /// How many clients it serves.
    #[must_use]
    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Whether it is its logind session's display server: it holds its
    /// seat through logind, whose control of the session it took
    /// (`TakeControl`), as a compositor on a DRM device does. Headless, or
    /// nested in a session it was started in from a terminal, it is not.
    #[must_use]
    pub const fn is_display_server(&self) -> bool {
        self.seat.is_some()
    }

    /// Says the lines said since the last call through `say`.
    pub fn say_said(&mut self, say: &mut impl FnMut(Priority, &str)) {
        for (priority, line) in self.take_said() {
            say(priority, &line);
        }
    }

    /// The lines said since the last call, taken.
    pub fn take_said(&mut self) -> Vec<(Priority, String)> {
        let mut said = std::mem::take(&mut self.said);
        said.append(&mut self.screen.take_said());
        said.append(&mut self.desktop.take_said());
        if let Some(shell) = &mut self.shell {
            said.append(&mut shell.take_said());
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

    /// Starts the shell's components ([`shell::COMPONENTS`]) from
    /// `program`, told the session's `locations`, at `now_us`, and keeps
    /// them running from here on: the
    /// near end of each socket a component is handed is served as a client
    /// of its role ([`Session::insert_shell_client`]), and its pidfd is
    /// watched from the next [`turn`].
    pub fn start_shell(&mut self, program: &Path, locations: &SessionLocations, now_us: i64) {
        let mut shell =
            Supervisor::new(program, &shell::COMPONENTS, std::env::vars_os(), locations);
        let mut started = Vec::new();
        shell.start(now_us, &mut |component| started.push(component));
        self.shell = Some(shell);
        self.serve_components(started);
    }

    /// Serves the sockets of the components `started`, each as a client of
    /// its component's role, and keeps their pidfds for the loop to watch.
    fn serve_components(&mut self, started: Vec<Started>) {
        for component in started {
            self.started_components.push(component.process);
            let role = component.role;
            for stream in component.sockets {
                self.accept_as(Accepted::Client(stream), || ClientAccess::shell(role));
            }
        }
    }

    /// Ends the shell's components, or the greeter: the session stops.
    pub fn stop_shell(&mut self) {
        if let Some(shell) = &mut self.shell {
            shell.stop();
        }
        if let Some(greeter) = self.greeter.take() {
            greeter.stop();
        }
    }

    /// Starts the greeter from `program` on `login`, the login daemon's
    /// connection, told the session's `locations`, as the session's one
    /// client: the near end of its Wayland
    /// socket served in the greeter's role ([`ShellRole::Greeter`]), its
    /// pidfd watched from the next [`turn`]. Where it cannot be started, that
    /// is said and the session stops, ended as a greeter that failed.
    pub fn start_greeter(
        &mut self,
        program: &Path,
        login: UnixStream,
        locations: &SessionLocations,
    ) {
        // Served before it is started: no greeter runs that is not served.
        // Where it cannot be started, the near end's peer is gone and the
        // client is let go as any whose peer closed.
        let started = UnixStream::pair().and_then(|(near, far)| {
            self.serve_greeter(near)?;
            Greeter::start(program, login, far, std::env::vars_os(), locations)
        });
        match started {
            Ok(greeter) => {
                self.started_components.push(greeter.process());
                self.greeter = Some(greeter);
                self.said.push((
                    Priority::Info,
                    format!("started the greeter from {}", program.display()),
                ));
            }
            Err(error) => {
                self.said.push((
                    Priority::Error,
                    format!(
                        "the greeter could not be started from {}: {}; the compositor ends",
                        program.display(),
                        atomos_error::said(&error)
                    ),
                ));
                self.greeter_ended = Some(Ended(ChildStatus::Exited(1)));
                self.stopping = true;
            }
        }
    }

    /// Serves `stream` as the greeter's connection, in the greeter's role
    /// ([`ShellRole::Greeter`], which holds no privileged global), and keeps
    /// the virtual terminals' keys alone from here on, as GNOME's login
    /// screen does ([`Keys::Greeter`]).
    ///
    /// # Errors
    ///
    /// Where the client cannot be served.
    pub fn serve_greeter(&mut self, stream: UnixStream) -> Result<(), io::Error> {
        self.input.set_keys(Keys::Greeter);
        self.insert_shell_client(stream, ShellRole::Greeter)
    }

    /// How the greeter ended, where the session stopped with it: the
    /// compositor's own exit status is its.
    #[must_use]
    pub const fn greeter_ended(&self) -> Option<Ended> {
        self.greeter_ended
    }

    /// Waits for the greeter, where it ended: the session stops with it.
    fn reap_greeter(&mut self) {
        let Some(ended) = self.greeter.as_ref().and_then(Greeter::ended) else {
            return;
        };
        self.greeter = None;
        self.greeter_ended = Some(ended);
        self.stopping = true;
        self.said.push((Priority::Notice, ended.said()));
    }

    /// Keeps the session's lock in `record` from here on, and starts it as
    /// the record handed back says -- locked, before any client is served
    /// or frame drawn, where the compositor before this one left the session
    /// locked or changing its lock ([`Desktop::keep_lock`]).
    pub fn keep_lock(&mut self, record: Record) {
        self.desktop.keep_lock(record);
    }

    /// Serves a client of the public socket: it sees the public globals
    /// alone (`atomos_wayland::access`).
    ///
    /// # Errors
    ///
    /// When the stream cannot be duplicated or made non-blocking.
    pub fn insert_client(&mut self, stream: UnixStream) -> Result<(), io::Error> {
        self.insert(stream, ClientAccess::public())
    }

    /// Serves a program the compositor started in `role` on `stream`, one
    /// end of a socket pair the compositor made and whose other end only
    /// that program holds (rules R22.34): a component of the shell, or the
    /// input method. It sees the privileged globals its role is given
    /// (desktop-quality SE-17), and no other client ever can. A program may
    /// hold more than one such connection.
    ///
    /// # Errors
    ///
    /// When the stream cannot be duplicated or made non-blocking.
    pub fn insert_shell_client(
        &mut self,
        stream: UnixStream,
        role: ShellRole,
    ) -> Result<(), io::Error> {
        self.insert(stream, ClientAccess::shell(role))
    }

    /// Serves `stream` as a client of `access`, dispatched on its own
    /// (`atomos_wayland::clients`).
    fn insert(&mut self, stream: UnixStream, access: ClientAccess) -> Result<(), io::Error> {
        self.clients
            .insert(&mut self.display.handle(), stream, Arc::new(access))?;
        Ok(())
    }

    /// Takes what the listening socket brought: a client to serve, or a
    /// line about accepting to say.
    pub fn accept(&mut self, accepted: Accepted) {
        match accepted {
            // A kiosk serves its program alone, one connection at a time.
            Accepted::Client(stream) if self.desktop.is_kiosk() => {
                self.connect_kiosk_client(stream);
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
            let app = source
                .identity()
                .app_id
                .clone()
                .unwrap_or_else(|| String::from("an unnamed app"));
            if let Err(error) = listen(source) {
                self.said.push((
                    Priority::Warning,
                    format!(
                        "the sandbox's socket of {app} is given up, as the loop refused it: {}",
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
    /// makes.
    fn accept_as(&mut self, accepted: Accepted, access: impl FnOnce() -> ClientAccess) {
        match accepted {
            Accepted::Client(stream) => {
                if let Err(error) = self.insert(stream, access()) {
                    self.client_refused(&error);
                }
            }
            Accepted::Resumed(said)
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

    /// Says why a client could not be served.
    fn client_refused(&mut self, error: &io::Error) {
        self.said.push((
            Priority::Warning,
            format!(
                "a client could not be served: {}",
                atomos_error::said(error)
            ),
        ));
    }

    /// Serves `stream` as the kiosk's program's client, where no client is
    /// connected; closes it at once where one is.
    fn connect_kiosk_client(&mut self, stream: UnixStream) {
        self.kiosk_client_left();
        if self.kiosk_client.is_some() {
            drop(stream);
            self.said.push((
                Priority::Warning,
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
        let access = Arc::new(ClientAccess::public());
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
                self.said
                    .push((Priority::Info, "the kiosk's program connected".to_owned()));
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
                "the kiosk's program left; waiting for it to connect again".to_owned(),
            ));
        }
    }

    /// Reads every client's requests and acts on them, each client on its
    /// own: a client whose request the compositor failed in, that held it
    /// too long or that holds too much is disconnected, and that is said;
    /// schedules a frame where something changed or a client waits for
    /// one.
    ///
    /// # Errors
    ///
    /// When the clients' sockets cannot be polled, the dispatching thread's
    /// processor clock cannot be read, or the protocol's backend failed in
    /// itself, which ends the session.
    pub fn dispatch_clients(&mut self, now_us: i64) -> Result<(), Error> {
        self.desktop.dispatched_us = now_us;
        self.clients
            .dispatch(&mut self.display, &mut self.desktop)?;
        for dropped in self.clients.take_dropped() {
            self.said.push((Priority::Warning, dropped.to_string()));
        }
        self.kiosk_client_left();
        self.desktop.repick_if_stale(milliseconds(now_us));
        self.place_cursor(None);
        self.want_frames(now_us);
        self.flush();
        Ok(())
    }

    /// Hands `event` of the devices to whom it is for, and does what a key
    /// asks of the session; lights the keyboards as the locks are, and
    /// schedules a frame where something changed.
    pub fn input(&mut self, event: Event, now_us: i64) {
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
        let areas: Vec<Rectangle<Logical>> = self.heads.iter().map(|head| head.area).collect();
        let on_planes = self
            .screen
            .place_cursor(&mut self.desktop, &areas, input_us);
        self.desktop.set_cursor_on_planes(on_planes);
        self.said.append(&mut self.screen.take_said());
    }

    /// Schedules the frames what changed asks for: every head's where the
    /// desktop changed, which draws each anew; the primary's alone where
    /// only a client waits for a frame callback.
    fn want_frames(&mut self, now_us: i64) {
        if self.desktop.is_damaged() {
            for head in &mut self.heads {
                head.dirty = true;
                head.clock.schedule_update(now_us);
            }
        } else if self.desktop.wants_frame() {
            self.heads[0].clock.schedule_update(now_us);
        }
    }

    /// Reads what the seat's devices brought, where the session has a
    /// seat, and hands it on; what their reader said of them since it was
    /// last read -- a device found, or refused -- is said in its turn.
    ///
    /// # Errors
    ///
    /// When the devices' events cannot be read.
    pub fn read_devices(&mut self, now_us: i64) -> Result<(), Error> {
        self.ask_devices(now_us, |_| Ok(()))
    }

    /// Asks the seat's devices `ask`, where the session has a seat, then
    /// reads what they brought -- what the asking queued among it -- and
    /// hands it on; what their reader said of them meanwhile is said in its
    /// turn.
    fn ask_devices(
        &mut self,
        now_us: i64,
        ask: impl FnOnce(&mut dyn Devices) -> Result<(), input::Error>,
    ) -> Result<(), Error> {
        // An absolute pointer -- a tablet, a virtual machine's -- spans
        // every monitor, as Mutter maps one to the whole stage, whose
        // corner is the logical space's origin (`laid_out`).
        let (_, size) = screen_space(&self.heads);
        let Some(seat) = &mut self.seat else {
            return Ok(());
        };
        let events =
            ask(seat.devices.as_mut()).and_then(|()| seat.devices.events(size.width, size.height));
        self.said.append(&mut seat.devices.take_said());
        for event in events? {
            self.input(event, now_us);
        }
        Ok(())
    }

    /// The session left the front: the devices are let go, and what that
    /// released is handed on; the clients with the keyboard and the pointer
    /// are told they left, every key is up, its locks kept, and the switch
    /// is cancelled; nothing is drawn.
    fn leave_front(&mut self, now_us: i64) -> Result<(), Error> {
        self.in_front = false;
        self.switching_until_us = None;
        // Another holder draws now: what is on the screen is not ours.
        for head in &mut self.heads {
            head.drawn_alone = false;
            head.shown_alone = false;
        }
        self.ask_devices(now_us, |devices| {
            devices.suspend();
            Ok(())
        })?;
        self.desktop.set_in_front(false, milliseconds(now_us));
        self.input.lose_keys(&mut self.desktop);
        self.screen.set_active(false);
        self.flush();
        Ok(())
    }

    /// The session is in front again: the monitors read again and laid
    /// out, a failure to read them said; the devices taken again and read,
    /// the keyboard and the pointer given where they belong, a frame that
    /// was never shown answered, and the whole screen drawn anew.
    fn come_to_front(&mut self, now_us: i64) -> Result<(), Error> {
        self.in_front = true;
        self.switching_until_us = None;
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
        self.flush();
        Ok(())
    }

    /// Reads what logind said of the session, and follows it: away from
    /// the front, the devices go and nothing is drawn; back, they are taken
    /// again and the whole screen is drawn anew.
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
                            String::from("the session is in front again"),
                        ));
                    }
                    Change::Active(false) if self.in_front => {
                        self.leave_front(now_us)?;
                        self.said
                            .push((Priority::Notice, String::from("the session left the front")));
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
                    // As the session is already; taken already, or gone:
                    // what follows is the session's leaving the front, or
                    // libinput's own removal of a device. A lock, an
                    // unlock and a sleep are read and dropped until the
                    // lock screen's session part (roadmap M22.109) acts on
                    // them.
                    Change::Active(_)
                    | Change::Paused { .. }
                    | Change::Resumed { .. }
                    | Change::Lock
                    | Change::Unlock
                    | Change::Sleep(_) => {}
                }
            }
        }
    }

    /// Does what a key asked of the session.
    ///
    /// A switch of the virtual terminal is logind's to make, and logind is
    /// asked first: a switch it refuses changes nothing on the screen. Once
    /// it said yes, the session lets go of its picture at once
    /// ([`Screen::set_active`]), before logind -- which answers before it
    /// pauses the session -- gives DRM's master to the next session
    /// (decision 0293, rule 3). Where logind said yes but has not said the
    /// session left within [`SWITCH_WAIT_US`], the screen is drawn again.
    fn request(&mut self, request: Request, now_us: i64) {
        match request {
            Request::SwitchToTerminal(terminal) => {
                let Some(seat) = &self.seat else {
                    self.said.push((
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
                // A session with no terminal of its own is refused by
                // `switch_to` before logind is asked, and keeps its
                // picture: a yes always comes from a session in front.
                let switched = logind.borrow_mut().switch_to(terminal);
                match switched {
                    Ok(()) => {
                        self.screen.set_active(false);
                        self.switching_until_us = Some(now_us + SWITCH_WAIT_US);
                    }
                    Err(error) => self.said.push((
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

    /// The screen the session let go of for a switch logind accepted but
    /// never made, drawn again whole.
    fn show_again(&mut self, now_us: i64) {
        self.screen.set_active(true);
        self.screen.invalidate();
        self.desktop.redraw();
        self.want_frames(now_us);
    }

    /// A picture of the desktop as `asked` -- the whole screen, every
    /// output as they are laid side by side, or an area of it, the pointer
    /// in it or not -- taken at `now_us` and shown to the person by its
    /// flash, which the next frames draw from its start
    /// ([`crate::capture`]). A capture waits for the last one's flash to
    /// end. Its picture comes once the GPU has read it back, through
    /// `delivery`, under the ticket returned ([`Session::read_back`]); the
    /// compositor's thread does not wait for it.
    ///
    /// # Errors
    ///
    /// [`capture::Error`]: the session not in front of its seat, an area
    /// not wholly on the screen, the last capture still flashing, or the
    /// renderer failing -- one older than OpenGL ES 3.0 among its
    /// failures.
    pub fn capture(
        &mut self,
        asked: Asked,
        now_us: i64,
        delivery: Delivery,
    ) -> Result<Ticket, capture::Error> {
        if !self.in_front {
            return Err(capture::Error::Away);
        }
        let (space, size) = screen_space(&self.heads);
        let area = capture::area(asked.area, size)?;
        // Each capture is shown on its own: the next waits until the last
        // one's flash has ended.
        if self.flashing.is_some() || self.flash.is_some() {
            let since_us = self
                .captured_us
                .map_or(0, |captured_us| now_us.saturating_sub(captured_us));
            return Err(capture::Error::TooSoon { since_us });
        }
        let ticket = capture::start(
            self.screen.renderer(),
            &mut self.readbacks,
            &mut self.desktop,
            space,
            size,
            area,
            asked.cursor,
        )?;
        self.capturing.insert(ticket, (area, delivery));
        self.captured_us = Some(now_us);
        self.flashing = Some(area);
        self.want_flash_frames(now_us);
        Ok(ticket)
    }

    /// Takes every capture's read back on by the step the GPU finished
    /// since the last call -- its copy sent once its drawing is done -- and
    /// delivers each picture read back where its capture said, waking its
    /// taker: what the loop does when [`Session::readbacks`] is readable,
    /// and what a taker without a loop calls itself.
    pub fn read_back(&mut self) {
        let renderer = self.screen.renderer();
        // The read backs are the renderer's own: finished refuses no other.
        let finished = self.readbacks.finished(renderer).unwrap_or_default();
        let read: Vec<_> = finished
            .into_iter()
            .filter_map(|(ticket, pixels)| {
                let (area, delivery) = self.capturing.remove(&ticket)?;
                Some((ticket, area, delivery, pixels))
            })
            .collect();
        for (ticket, area, delivery, pixels) in read {
            let picture = pixels.map_err(capture::Error::from).map(|pixels| Picture {
                width: area.width,
                height: area.height,
                pixels,
            });
            // A taker gone takes nothing: its picture goes with the send.
            let _delivered = delivery.to.send((ticket, picture));
            // Pinged, then dropped: a source whose last ping goes leaves
            // the loop.
            delivery.wake.iter().for_each(Ping::ping);
        }
    }

    /// The descriptor that is readable once a capture's read back took a
    /// step: [`Session::read_back`] takes it on.
    #[must_use]
    pub fn readbacks(&self) -> BorrowedFd<'_> {
        self.readbacks.as_fd()
    }

    /// Tells the shell's components what changed, each its next piece
    /// where its connection has room, sends every client what was queued
    /// for it, and awaits room on the connections of the components that
    /// have more to be told: the loop wakes once one has
    /// ([`serve_clients`]' source of [`Clients::room_waker`]).
    pub fn flush(&mut self) {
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
    /// from the overview come back, or a shell's component started again
    /// --, in microseconds.
    #[must_use]
    pub fn deadline(&self) -> Option<i64> {
        let restart = self.shell.as_ref().and_then(Supervisor::deadline);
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
            .chain(self.screen.cursor_deadline())
            .chain(self.desktop.retired_deadline())
            .chain(self.desktop.deadline())
            .chain(restart)
            .chain(self.blank_deadline())
            .chain(self.desktop.handover_deadline())
            .chain(
                self.stop_asked_us
                    .map(|asked| asked.saturating_add(STOP_BOUND_US)),
            )
            .chain(self.switching_until_us)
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
        self.screen.invalidate();
        self.desktop.redraw();
        self.want_frames(now_us);
        self.said.push((Priority::Info, said.to_owned()));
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
                self.said.push((
                    Priority::Info,
                    format!("the screen is off: {seconds} s without input"),
                ));
            }
            Err(error) => {
                // Tried again after another such time.
                blanking.show(now_us);
                self.said.push((
                    Priority::Warning,
                    format!(
                        "the screen could not be turned off: {}",
                        atomos_error::said(&error)
                    ),
                ));
            }
        }
    }

    /// Does what is due at `now_us`: draws again a screen let go for a
    /// switch logind accepted but did not make ([`SWITCH_WAIT_US`]), the
    /// desktop's own -- the switcher's list shown, a departed window come
    /// back --, then presents the frames whose time has come, dispatches the
    /// frames the clocks ask for, head by head, reaps the shell's components
    /// that ended and starts again those whose time has come.
    ///
    /// # Errors
    ///
    /// When the screen fails to draw.
    pub fn advance(&mut self, now_us: i64) -> Result<(), Error> {
        if self.switching_until_us.is_some_and(|until| until <= now_us) {
            self.switching_until_us = None;
            self.show_again(now_us);
            self.said.push((
                Priority::Warning,
                format!(
                    "logind accepted a switch of the virtual terminal, but the session was \
                     still in front {} ms later: its screen is drawn again",
                    SWITCH_WAIT_US / 1000
                ),
            ));
        }
        self.follow_darkness(now_us);
        self.desktop.advance(now_us);
        // The handover frame waited for content until its deadline: what
        // there is is revealed, from the next frame where one is drawn --
        // away from the front, the deadline is past all the same.
        if self.desktop.reveal_past_deadline(now_us, self.in_front) {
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
                if !self.screen.is_busy(index)
                    && let Some(target) = self.heads[index].clock.due(now_us)
                {
                    self.frame(index, target, now_us)?;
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
        let ended = mem::take(&mut self.component_ended);
        if ended {
            self.reap_greeter();
        }
        if let Some(shell) = &mut self.shell {
            if ended {
                shell.reap(now_us);
            }
            let mut started = Vec::new();
            shell.advance(now_us, &mut |component| started.push(component));
            self.serve_components(started);
        }
        self.blank_when_due(now_us);
        self.follow_darkness(now_us);
        self.flush();
        Ok(())
    }

    /// Commits the cursor planes whose moves' time has come -- after the
    /// frames, which carry the pointer where one is committed --, counts
    /// the moves shown, and where the screen gave its planes up, draws the
    /// pointer into the frames; where the device is another session's,
    /// draws nothing until it is back.
    fn commit_cursors(&mut self, now_us: i64) {
        // When each head's next frame is to be ready, by its dispatch and
        // the estimate of its drawing, the GPU's included (D-7): a frame
        // ready after the blank leaves the move to the plane; before the
        // first estimate, no frame carries one.
        let frames: Vec<Option<i64>> = self
            .heads
            .iter()
            .map(|head| {
                let clock = &head.clock;
                Some(
                    clock
                        .ready_time()?
                        .saturating_add(clock.max_update_time_estimate_us()?),
                )
            })
            .collect();
        match self.screen.commit_cursors(now_us, &frames) {
            Ok(on_planes) => {
                if !on_planes && self.desktop.is_cursor_on_planes() {
                    self.desktop.set_cursor_on_planes(false);
                    self.want_frames(now_us);
                }
            }
            Err(Error::Away) => self.screen.set_active(false),
            Err(error) => self.say_failure("the pointer could not be moved", &error),
        }
        for (to_commit_us, to_screen_us) in self.screen.take_cursor_measures() {
            self.statistics.record_pointer(to_commit_us, to_screen_us);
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
                let fault = drawn(waiting, flip, &mut self.statistics);
                if head.drawing == DrawingSaid::Nothing {
                    self.said.push(timing_said(&head.name, flip.drawing));
                }
                if let Some(fault) = &fault
                    && head.drawing != DrawingSaid::Fault
                {
                    self.said.push((
                        Priority::Warning,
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
        self.advance(now_us)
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
        let (heads, outputs, mut untold) = laid_out(&self.screen.heads());
        self.said.append(&mut untold);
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
            for waiting in gone.waiting.drain(..) {
                let time = callback_time(now_us);
                for callback in waiting.callbacks {
                    callback.done(time);
                }
                // Its monitor went before the frame was shown.
                presentation::discarded(waiting.feedback);
            }
        }
        self.desktop
            .set_outputs(&self.display.handle(), outputs, now_us);
        // The pointer is placed on the heads as they are now.
        self.desktop.mark_cursor_changed();
        self.place_cursor(None);
        let names: Vec<String> = self.desktop.output_names();
        self.said.push((
            Priority::Notice,
            format!("the monitors are {}", names.join(", ")),
        ));
        self.want_frames(now_us);
        self.flush();
    }

    /// What the frame of the head at `index`, drawn or found unchanged at
    /// `now_us`, answers: the primary head paces the clients, and answers
    /// the frame callbacks of the surfaces a person sees at it, with what
    /// it found seen, and the presentation feedback; the others draw what
    /// changed.
    fn answered(
        &mut self,
        index: usize,
        now_us: i64,
    ) -> (Vec<WlCallback>, Vec<WpPresentationFeedback>) {
        let feedback = self.feedback_of(index);
        if index != 0 {
            return (Vec::new(), feedback);
        }
        self.desktop.update_occlusion(now_us);
        (self.desktop.take_callbacks(), feedback)
    }

    /// The presentation feedback the frame of the head at `index` answers,
    /// taken: the primary head's, which paces the clients; the others
    /// answer none.
    fn feedback_of(&mut self, index: usize) -> Vec<WpPresentationFeedback> {
        if index == 0 {
            self.desktop.take_feedback()
        } else {
            Vec::new()
        }
    }

    fn frame(&mut self, index: usize, target: Target, now_us: i64) -> Result<(), Error> {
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
        self.desktop.set_frame_time(frame, self.heads[index].area);
        self.flash_for(index, frame);
        let head = &self.heads[index];
        if concealed || (!head.dirty && !self.desktop.is_damaged()) {
            let (callbacks, feedback) = self.answered(index, now_us);
            self.unchanged(index, callbacks, feedback, false, presented_us, now_us);
            return Ok(());
        }
        let area = head.area;
        // Locked since the last frame: this one is drawn into buffers that
        // never held the session's picture (decision 0293, rule 4).
        if self.desktop.take_renewal() {
            self.screen.renew();
        }
        let neutral = self.desktop.leaves_the_screen();
        let started_us = self.screen.now_us()?;
        let at_us = match self
            .screen
            .render(index, &mut self.desktop, area, interval_us)
        {
            Ok(Rendered::Shown(at_us)) => Some(at_us),
            Ok(Rendered::Flipping) => None,
            Ok(Rendered::Unchanged) => {
                // What changed was nothing the head shows: answered as a
                // frame with nothing new, which shows what a lock waits
                // for already.
                self.heads[index].dirty = false;
                let (callbacks, feedback) = self.answered(index, now_us);
                self.unchanged(index, callbacks, feedback, locking, presented_us, now_us);
                return Ok(());
            }
            Err(Error::Away) => {
                self.dropped_away(index, now_us);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        self.heads[index].drawn_alone = neutral;
        let done_us = self.screen.now_us()?;
        let (callbacks, feedback) = self.answered(index, now_us);
        let head = &mut self.heads[index];
        head.dirty = false;
        head.before = Before::Pending {
            predicted_us: presented_us,
        };
        head.clock.record_flip_time(done_us);
        self.render_us = Some(done_us - started_us);
        let painted = self.screen.painted(index);
        let pixels = |length: i32| u64::try_from(length).unwrap_or_default();
        let output = pixels(area.size.width) * pixels(area.size.height);
        // A frame of the handover frame alone hides what it covers and
        // draws little: only a whole output's content tells the pace.
        if painted.damaged >= output && !neutral {
            self.pace.record(done_us - started_us);
        }
        self.statistics
            .record_drawn(done_us - started_us, output, painted.damaged, painted.drawn);
        self.checked(index);
        let first_frame = self.first_frame_drawn(index);
        self.heads[index].waiting.push_back(Waiting {
            callbacks,
            feedback,
            at_us,
            sequence: None,
            target_us: target.presentation_time_us.filter(|_| target.is_target),
            predicted_us: Some(presented_us),
            committed_us: now_us + (done_us - started_us),
            ready_us: done_us,
            overdue_said: false,
            drew: if neutral {
                Drew::HandoverAlone
            } else {
                Drew::Content
            },
            locking,
            first_frame,
        });
        self.follow_motion(index, now_us);
        self.said.append(&mut self.screen.take_said());
        if self.screen.take_heads_changed() {
            self.lay_out(now_us);
        }
        self.follow_damage(now_us);
        Ok(())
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
    /// after it, never a second frame for the same time.
    fn follow_motion(&mut self, index: usize, now_us: i64) {
        let moving = self.desktop.moving_areas();
        let head = &mut self.heads[index];
        if moving
            .iter()
            .any(|area| head.area.intersection(*area).is_some())
        {
            head.dirty = true;
            head.clock.schedule_update(now_us);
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

    /// Switches the check of every frame drawn against it drawn whole on
    /// or off ([`crate::compose`]), and says so.
    pub fn set_checking(&mut self, on: bool) {
        self.checking = on;
        self.screen.set_checking(on);
        let now = if on { "on" } else { "off" };
        self.said.push((
            Priority::Notice,
            format!("the check of every frame against it drawn whole is {now}"),
        ));
    }

    /// Whether the check of every frame is on.
    #[must_use]
    pub const fn is_checking(&self) -> bool {
        self.checking
    }

    /// A frame of the head at `index` with nothing new to draw: its
    /// callbacks and its presentation feedback are answered at
    /// `presented_us`, the vertical blank it was for, and the head's clock
    /// is told it was not drawn; `locking` where it shows what a lock
    /// waits for already.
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
        callbacks: Vec<WlCallback>,
        feedback: Vec<WpPresentationFeedback>,
        locking: bool,
        presented_us: i64,
        now_us: i64,
    ) {
        self.statistics.record_unchanged();
        let head = &mut self.heads[index];
        head.before = Before::Unchanged;
        head.clock.notify_discarded(now_us);
        head.waiting.push_back(Waiting {
            callbacks,
            feedback,
            at_us: Some(presented_us.max(now_us.saturating_add(1))),
            sequence: None,
            target_us: None,
            predicted_us: None,
            committed_us: now_us,
            ready_us: 0,
            overdue_said: false,
            drew: Drew::Nothing,
            locking,
            first_frame: None,
        });
    }

    /// logind took the device before it said the session left the front:
    /// the frame of the head at `index` is dropped, and nothing is drawn
    /// until the session is in front again. Its callbacks stay held: the
    /// first frame shown then answers those of what it shows.
    fn dropped_away(&mut self, index: usize, now_us: i64) {
        self.screen.set_active(false);
        // Nothing of the frame is shown: its content never was.
        atomos_wayland::presentation::discarded(self.feedback_of(index));
        let head = &mut self.heads[index];
        head.before = Before::Unchanged;
        head.clock.notify_discarded(now_us);
        head.waiting.push_back(Waiting {
            callbacks: Vec::new(),
            feedback: Vec::new(),
            at_us: None,
            sequence: None,
            target_us: None,
            predicted_us: None,
            committed_us: now_us,
            ready_us: 0,
            overdue_said: false,
            drew: Drew::Nothing,
            locking: false,
            first_frame: None,
        });
        self.said.push((
            Priority::Notice,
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
        if let Some(connected_us) = waiting.first_frame {
            self.said.push((
                Priority::Info,
                format!(
                    "the kiosk's program showed its first frame, {} ms after it connected",
                    (at_us - connected_us) / 1000
                ),
            ));
        }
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
        presentation::presented(
            waiting.feedback,
            self.desktop.primary_output(),
            &Presented {
                time: Duration::from_micros(u64::try_from(at_us).unwrap_or(0)),
                refresh: u32::try_from(interval_ns).map_or(Refresh::Unknown, Refresh::Fixed),
                sequence: waiting.sequence.unwrap_or(0),
                // A time a page flip's event said is the kernel's, taken
                // at the retrace the flip completed in; any other is the
                // frame clock's prediction.
                flags: if waiting.sequence.is_some() {
                    Kind::VSYNC | Kind::HW_CLOCK | Kind::HW_COMPLETION
                } else {
                    Kind::empty()
                },
            },
        );
        if waiting.drew != Drew::Nothing {
            self.heads[index].shown_alone = waiting.drew == Drew::HandoverAlone;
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
        // A lock is told `locked` once every head showed a frame drawn for
        // it: a monitor still showing the session would betray it (SE-20).
        // A mark outlives its lock only where that lock was abandoned before
        // `locked` -- a lock not told `locked` cannot unlock -- which leaves
        // the session locked: the monitor has shown nothing else since, so
        // the mark holds for the next lock too.
        if waiting.locking {
            self.heads[index].lock_shown = true;
            if self.heads.iter().all(|head| head.lock_shown) {
                for head in &mut self.heads {
                    head.lock_shown = false;
                }
                self.desktop.lock_frame_presented();
            }
        }
        if waiting.drew != Drew::Nothing {
            let clock = &mut self.heads[index].clock;
            let refresh_us = clock.refresh_interval_us();
            let late = waiting
                .target_us
                .is_some_and(|target_us| is_late(target_us, at_us, refresh_us));
            self.statistics.record_presented(late);
            clock.notify_presented(
                &Presentation {
                    time_us: at_us,
                    vsync: true,
                    kms_ready_time_us: waiting.ready_us,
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
        for head in &mut self.heads {
            head.dirty = true;
            head.clock.schedule_update(now_us);
        }
    }
}

/// What the drawing of the frame `waiting`, shown by `flip`, says for
/// the frame clock and the statistics: where its buffer's fences said
/// when it ended, by the flip, that time is the update's ready time -- the
/// clock takes the later of it and the commit's, as Mutter's takes the
/// later of `kms_ready_time_us` and the flip's -- and counted, by its
/// commit or after it; what of the drawing is a fault to say, where one is.
fn drawn(waiting: &mut Waiting, flip: Flip, statistics: &mut Statistics) -> Option<String> {
    match flip.drawing {
        Drawing::Unknown => None,
        Drawing::Finished(at_us) if at_us <= flip.time_us => {
            statistics.record_fenced(at_us <= waiting.ready_us);
            waiting.ready_us = at_us;
            None
        }
        // Finished after it was shown, or not yet: the display did not
        // wait, and the time is no update's.
        Drawing::Finished(_) | Drawing::Unfinished => Some(String::from(
            "was shown before the GPU finished drawing it: the display did not wait for \
             its buffer's fences",
        )),
        Drawing::Failed(error) => Some(format!(
            "was shown though the GPU failed to draw it ({}): its driver reset the GPU or \
             cancelled the work",
            io::Error::from(error)
        )),
    }
}

/// The line said of the head `name` at its first frame shown: what its
/// frames are timed by, as its first flip's `drawing` says -- the fences
/// of their buffers, or, where those cannot be read, their commits alone,
/// which leaves a GPU's drawing out of the frame clock's estimate, a
/// fallback said rather than kept silent.
fn timing_said(name: &str, drawing: Drawing) -> (Priority, String) {
    if drawing == Drawing::Unknown {
        (
            Priority::Warning,
            format!(
                "the frames of {name} are timed by their commits alone: their buffers' \
                 fences cannot be read, so the time a GPU takes to draw them is not counted"
            ),
        )
    } else {
        (
            Priority::Notice,
            format!("the frames of {name} are timed by the fences of their buffers"),
        )
    }
}

/// The screen's logical space as a capture takes it: the rectangle of
/// every head's area, and its size in pixels, at scale 1.
fn screen_space(heads: &[Driven]) -> (Rectangle<Logical>, atomos_graphics::Size) {
    let space = heads
        .iter()
        .map(|head| head.area)
        .reduce(Rectangle::union)
        .unwrap_or_default();
    let pixels = |length: i32| u32::try_from(length).unwrap_or_default();
    (
        space,
        atomos_graphics::Size {
            width: pixels(space.size.width),
            height: pixels(space.size.height),
        },
    )
}

/// The heads `heads` of a screen as the session drives them, each with a
/// new clock, laid side by side from the left at the tops, the outputs
/// clients are told of, and a line for each head that is drawn but told of
/// to no client: one whose name, description, make or model holds a NUL,
/// which no Wayland string carries. The screens' texts are a connector's
/// name and an EDID's printable ASCII, so none holds one; the line says it
/// where a screen ever gives one.
fn laid_out(heads: &[Head]) -> (Vec<Driven>, Vec<Output>, Vec<(Priority, String)>) {
    let mut left = 0_i32;
    let mut driven = Vec::new();
    let mut outputs = Vec::new();
    let mut untold = Vec::new();
    for head in heads {
        let size = Size::new(
            i32::try_from(head.size.width).unwrap_or(i32::MAX),
            i32::try_from(head.size.height).unwrap_or(i32::MAX),
        );
        let location = Point::new(left, 0);
        left = left.saturating_add(size.width);
        driven.push(Driven {
            name: head.name.clone(),
            serial: head.serial,
            clock: FrameClock::new(head.refresh_millihertz, head.vblank_duration_us),
            waiting: VecDeque::new(),
            area: Rectangle::new(location, Size::new(size.width, size.height)),
            dirty: true,
            lock_shown: false,
            drawing: DrawingSaid::Nothing,
            drawn_alone: false,
            shown_alone: false,
            before: Before::Unchanged,
        });
        let millimetres = |value: u32| i32::try_from(value).unwrap_or_default();
        let told = (|| {
            Ok::<_, InteriorNul>((
                WireString::new(&head.name)?,
                WireString::new(&head.description)?,
                WireString::new(&head.make)?,
                WireString::new(&head.model)?,
            ))
        })();
        let (name, description, make, model) = match told {
            Ok(texts) => texts,
            Err(refused) => {
                untold.push((
                    Priority::Warning,
                    format!(
                        "the head {:?} is drawn and told of to no client: {}",
                        head.name,
                        atomos_error::said(&refused)
                    ),
                ));
                continue;
            }
        };
        outputs.push(Output::new(
            Identity {
                name,
                description,
                make,
                model,
                size_millimetres: Size::new(
                    millimetres(head.size_millimetres.0),
                    millimetres(head.size_millimetres.1),
                ),
            },
            State {
                mode: Mode {
                    size,
                    refresh: i32::try_from(head.refresh_millihertz).unwrap_or(i32::MAX),
                },
                transform: Transform::Normal,
                scale: 1,
                location,
            },
        ));
    }
    (driven, outputs, untold)
}

/// The signal that switches the check of every frame drawn against it
/// drawn whole on, and off again ([`crate::compose`]): what the desktop's
/// QEMU tests send the compositor, as the person whose session it is.
pub const CHECK_SIGNAL: Signal = Signal::USR1;

/// How long a session that asked logind for a switch waits, its screen
/// let go, for logind to say it left the front, in microseconds: a switch
/// takes logind a few milliseconds -- the devices paused, the console
/// switched -- and a kernel that keeps the consoles where they are
/// (`VT_LOCKSWITCH`) never makes it.
pub const SWITCH_WAIT_US: i64 = 2_000_000;

/// SIGTERM, SIGINT and SIGHUP, which stop the session, and
/// [`CHECK_SIGNAL`], blocked in the calling thread and read from a
/// descriptor: made before any other thread starts -- Mesa starts its own
/// with the screen -- so that every thread inherits the block, and no
/// signal can end the process by its default action or go unread. SIGHUP
/// is how a session ends as much as SIGTERM: logind's scope of a session
/// sends it right after SIGTERM (`SendSIGHUP=yes`), and its default action
/// ended the compositor before it could give anything back.
///
/// # Errors
///
/// When the signals cannot be blocked or their descriptor made.
pub fn signals() -> Result<Signals, Error> {
    Ok(Signals::new(&[
        Signal::TERM,
        Signal::INT,
        Signal::HUP,
        CHECK_SIGNAL,
    ])?)
}

/// Adds the sources of `session`'s clients to the loop of `handle`, each
/// of which dispatches them ([`Session::dispatch_clients`]): their sockets,
/// ready when one has something to read, and the room of the connections
/// the shell's state waits on ([`Clients::room_waker`]), ready while one
/// has room -- the dispatch's flush tells it its next piece. A connection
/// awaited whose flush failed was ended ([`Clients::room`]) and stays
/// ready until a dispatch forgets it: `wayland-backend` 0.3.17 marks a
/// client ended (`rs/server_impl/client.rs:325-328`) and drops it only in
/// a dispatch of a client that sent something
/// (`rs/server_impl/common_poll.rs:81-106`), which none may do soon, and
/// [`Clients::dispatch`] forgets the ended before it reads any.
///
/// # Errors
///
/// When a descriptor cannot be duplicated or a source registered.
pub fn serve_clients<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    session: &mut Session<S>,
) -> Result<(), Error> {
    let sockets = session.display.backend().poll_fd().try_clone_to_owned()?;
    let room = session.clients.room_waker().try_clone_to_owned()?;
    for ready in [sockets, room] {
        handle.insert_source(Generic::new(ready), |(), session: &mut Session<S>| {
            session
                .dispatch_clients(session.now_us()?)
                .map_err(io::Error::other)?;
            Ok(PostAction::Continue)
        })?;
    }
    Ok(())
}

/// The event loop of `session`, with the display, `signals` ([`signals`])
/// and the DRM device as its sources -- and no listening socket: a client
/// comes only by one [`listen`] adds, or on a socket the compositor
/// connected itself.
///
/// # Errors
///
/// When a source cannot be registered.
pub fn event_loop<S: Screen + 'static>(
    session: &mut Session<S>,
    signals: Signals,
) -> Result<EventLoop<Session<S>>, Error> {
    let event_loop = EventLoop::<Session<S>>::new()?;
    let handle = event_loop.handle();
    serve_clients(&handle, session)?;
    handle.insert_source(signals, |signal, session: &mut Session<S>| {
        if signal == CHECK_SIGNAL {
            session.set_checking(!session.checking);
            return;
        }
        session.ask_to_stop(&signal.to_string());
    })?;
    session.screen.register(&handle)?;
    watch_read_backs(&handle, session)?;
    watch_seat(&handle, session)?;
    Ok(event_loop)
}

/// Adds `socket` to the loop of `handle`: each client it accepts is served
/// ([`Session::accept`]). Its place in the loop, which the session's end
/// takes it out of ([`crate::ending`]).
///
/// # Errors
///
/// When the loop refuses it.
pub fn listen<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    socket: ListeningSocketSource,
) -> Result<RegistrationToken, Error> {
    Ok(
        handle.insert_source(socket, |accepted, session: &mut Session<S>| {
            session.accept(accepted);
        })?,
    )
}

/// Adds the session's read backs to the loop of `handle`: each step a
/// capture's read back took is taken on, and its pixels, once the GPU read
/// them back, kept for their caller, who is woken ([`Session::read_back`]).
///
/// # Errors
///
/// When the descriptor cannot be duplicated, or the loop refuses it.
pub fn watch_read_backs<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    session: &Session<S>,
) -> Result<(), Error> {
    let told = session.readbacks().try_clone_to_owned()?;
    handle.insert_source(Generic::new(told), |(), session: &mut Session<S>| {
        session.read_back();
        Ok(PostAction::Continue)
    })?;
    Ok(())
}

/// Adds the sources of `session`'s seat, where it has one, to the loop of
/// `handle`: its devices, read when their descriptor says they brought
/// something, and its bus, on which logind says when the session leaves
/// the front and comes back.
///
/// # Errors
///
/// When a descriptor cannot be duplicated, or the loop refuses it.
pub fn watch_seat<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    session: &Session<S>,
) -> Result<(), Error> {
    let Some(seat) = &session.seat else {
        return Ok(());
    };
    let devices = seat.devices.descriptor()?;
    handle.insert_source(Generic::new(devices), |(), session: &mut Session<S>| {
        session
            .read_devices(session.now_us()?)
            .map_err(io::Error::other)?;
        Ok(PostAction::Continue)
    })?;
    let bus = seat.logind.borrow().watch()?;
    handle.insert_source(Generic::new(bus), |(), session: &mut Session<S>| {
        session
            .read_logind(session.now_us()?)
            .map_err(io::Error::other)?;
        Ok(PostAction::Continue)
    })?;
    Ok(())
}

/// Adds a source to the loop of `handle` for each socket a sandbox made
/// since the last turn: each client it accepts is served sandboxed, with
/// the app's identity, until the sandbox hangs the socket up. A socket the
/// loop refuses is given up and said ([`Session::listen_on_sandboxes`]).
pub fn listen_on_sandboxes<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    session: &mut Session<S>,
) {
    session.listen_on_sandboxes(|source| {
        handle
            .insert_source(
                source,
                |(accepted, identity): ContextAccepted, session: &mut Session<S>| {
                    session.accept_sandboxed(accepted, identity);
                },
            )
            .map(drop)
    });
}

/// One turn of the loop: waits for a source or the session's next
/// deadline, at most `longest`, then does what is due.
///
/// # Errors
///
/// When the loop or a frame fails.
pub fn turn<S: Screen + 'static>(
    event_loop: &mut EventLoop<Session<S>>,
    session: &mut Session<S>,
    longest: Duration,
) -> Result<(), Error> {
    // A component started in the last turn is watched before the loop
    // waits: its pidfd becomes readable when it ends, once, and its
    // source goes then.
    for process in mem::take(&mut session.started_components) {
        event_loop
            .handle()
            .insert_source(Generic::new(process), |(), session: &mut Session<S>| {
                session.component_ended = true;
                Ok(PostAction::Remove)
            })
            .map_err(Error::from)?;
    }
    let now = session.now_us()?;
    let wait = session.deadline().map_or(longest, |deadline| {
        Duration::from_micros(u64::try_from(deadline.saturating_sub(now)).unwrap_or(0)).min(longest)
    });
    event_loop.dispatch(Some(wait), session)?;
    listen_on_sandboxes(&event_loop.handle(), session);
    // Whatever was asked of logind in the turn may have read its signals
    // with the answer.
    session.read_logind(session.now_us()?)?;
    session.advance(session.now_us()?)
}

/// Serves Wayland on `event_loop` -- [`event_loop`]'s, whose sources
/// include SIGTERM, SIGINT and SIGHUP from the moment it is made -- until
/// one of them asks the session to stop, saying each line with `say`,
/// stopping the shell's components and saying last the frame statistics;
/// and telling `systemd` that it is alive (`WATCHDOG=1`) every half of the
/// time it watches for, where it watches: from the loop itself, so that a
/// loop that stands still -- the process stopped by a signal, or caught in
/// a turn -- falls silent, and systemd kills it and starts it again. The
/// session's end follows ([`crate::ending`]), which removes the socket.
///
/// # Errors
///
/// When the loop cannot be turned, the clock not read, or a frame fails.
pub fn serve<S: Screen + 'static>(
    session: &mut Session<S>,
    event_loop: &mut EventLoop<Session<S>>,
    mut say: impl FnMut(Priority, &str),
    systemd: &mut impl atomos_journal::notify::Supervisor,
) -> Result<(), Error> {
    // Half the time watched, a millisecond at the least, so that a watchdog
    // of a microsecond is no loop that never waits.
    let every_us = systemd.watchdog().map(|watched| {
        i64::try_from(watched.as_micros() / 2)
            .unwrap_or(i64::MAX)
            .max(1_000)
    });
    let mut alive_at = now_us()?;
    // What was said before the first turn -- the shell's components
    // started -- is said before the loop first waits; what giving the
    // screen up says, in the last turn, before the loop ends.
    loop {
        let stopping = session.may_stop(session.now_us()?);
        if stopping {
            session.give_up_screen();
        }
        session.say_said(&mut say);
        if stopping {
            break;
        }
        let longest = match every_us {
            Some(every) => {
                let now = now_us()?;
                if now - alive_at >= every {
                    systemd.tell("WATCHDOG=1");
                    alive_at = now;
                }
                let until = u64::try_from(alive_at.saturating_add(every) - now).unwrap_or(0);
                Duration::from_micros(until).min(LONGEST_WAIT)
            }
            None => LONGEST_WAIT,
        };
        turn(event_loop, session, longest)?;
    }
    session.stop_shell();
    say(Priority::Info, &session.statistics().said());
    Ok(())
}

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
pub const STOP_BOUND_US: i64 = crate::desktop::handover::PASSAGE_US + 2 * SLOW_FRAME_US;

/// The longest a turn of the loop sleeps without a reason to wake.
const LONGEST_WAIT: Duration = Duration::from_secs(60);

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;

    use super::{Head, Output, laid_out};
    use crate::monitor::Scale;

    /// A head of `name` and `model`, 320x240 at 60 Hz.
    fn head(name: &str, model: &str, serial: u64) -> Head {
        Head {
            name: name.to_owned(),
            description: format!("{name}'s screen"),
            make: "atomos".to_owned(),
            model: model.to_owned(),
            size_millimetres: (0, 0),
            size: atomos_graphics::Size {
                width: 320,
                height: 240,
            },
            refresh_millihertz: 60_000,
            vblank_duration_us: 0,
            scale: Scale::ONE,
            serial,
        }
    }

    #[test]
    fn a_head_whose_text_holds_a_nul_is_drawn_told_of_to_no_client_and_said() {
        // Partition: a head of texts the wire carries, and one whose model
        // holds a NUL, which no Wayland string can carry. Oracle: the wire's
        // grammar -- the head is driven and laid out in its place, no output
        // tells it as some other text, and a line says why.
        let (driven, outputs, untold) =
            laid_out(&[head("LEFT-1", "left", 1), head("RIGHT-1", "ri\0ght", 2)]);
        assert_eq!(driven.len(), 2);
        assert_eq!(driven[1].area.location.x, 320);
        assert_eq!(
            outputs.iter().map(Output::name).collect::<Vec<_>>(),
            ["LEFT-1"]
        );
        assert_eq!(
            untold,
            [(
                Priority::Warning,
                "the head \"RIGHT-1\" is drawn and told of to no client: the text holds a NUL \
                 at byte 2, which no Wayland string can carry"
                    .to_owned()
            )]
        );
    }
}
