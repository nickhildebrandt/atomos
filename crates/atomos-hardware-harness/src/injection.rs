// SPDX-License-Identifier: Apache-2.0

//! The injector driven against the session (decision 0263): a virtual
//! device attached until the compositor reads it, its steps -- a pointer's
//! motion, a finger's move on the touchpad ([`Pointing`]), a key pressed
//! and let go ([`Typing`]), the placing pointer put on a pixel and its
//! button held ([`Placing`]) -- and the kernel's frame recorder around
//! them ([`Recording`]), the steps timed by the display's own blanks
//! ([`Timing`]), and a folder's listing heard ([`Watching`]): the seams
//! the claims that inject ([`crate::claims::latency`],
//! [`crate::claims::gpu`], [`crate::claims::animation`],
//! [`crate::claims::resize`]) are tested through.
//!
//! **Every key and button held is let go on every way out.** The machine
//! keeps what its keyboard and placing pointer hold, and
//! [`Drive::detach`] lets each go before it takes the devices away, so
//! that a claim that fails half-way leaves nothing held in the person's
//! session -- whatever its own script let go before.
//!
//! A device is attached when a compositor of the session holds its event
//! node open: logind opens it for the compositor (`TakeDevice`) once udev
//! announced it and libinput asked for it, and only then do its events
//! reach the screen. The harness looks for the node among the descriptors
//! of every process that runs the compositor (`/proc/<pid>/fd`), every
//! [`POLL`], for at most [`ATTACHING`].
//!
//! A recording counts every blank only with the vblank interrupt kept on
//! (decision 0225: `drm.vblankoffdelay=0`). No image's command line sets
//! it -- kept on at rest, it would cost power on every machine --, and
//! with the kernel's default i915 turns the interrupt off as soon as
//! nothing waits for a blank: on the test laptop the trace held no blank
//! before the overview's first new frame in 71 to 85 of 100 openings
//! (2026-12-26, roadmap M22.614). So the harness keeps it on for the span
//! of each recording that counts blanks, the animation and resize claims'
//! ([`Blanks::Every`]: [`VBLANK_OFF_DELAY`] written 0, the value found
//! written back after), refuses to record, the claim unmet, where the
//! parameter cannot be read or written ([`Error::NotKeptOn`]), and fails
//! the run, loudly, where the value found cannot be written back
//! ([`Error::LeftOn`]). The latency claims record the blanks as the
//! machine delivers them ([`Blanks::Found`]): they count none, and what
//! they measure is what a person gets, the interrupt turned on again by
//! the first frame after a rest included.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_frametrace::marker::Marker;
use atomos_frametrace::tracefs::{self, Tracefs};
use atomos_syscall::event::epoll::{self, EventFlags, Events};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::io;
use atomos_syscall::time::{
    self, ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall::uinput::{BUTTON_LEFT, Description, Event};
use atomos_syscall_process::Errno;

use crate::input::{self, Emitter, Maker, TOUCHPAD_HEIGHT, TOUCHPAD_WIDTH};
use crate::machine::Machine;
use crate::pace::Pace;
use crate::session;

/// How long a device is given to be read by the compositor.
pub const ATTACHING: Duration = Duration::from_secs(10);

/// How often the compositor's descriptors are looked at while it is.
pub const POLL: Duration = Duration::from_millis(20);

/// The trace's buffer a CPU, in KiB: 8 MiB, room for a minute of the
/// display's events -- a run of the latency claims takes seconds.
pub const BUFFER_KIB: u32 = 8_192;

/// DRM's delay before an unused vblank interrupt goes off, in ms: 0
/// keeps it on, a negative one takes it off at once.
pub const VBLANK_OFF_DELAY: &str = "/sys/module/drm/parameters/vblankoffdelay";

/// A pointer's step, in its units: four counts, as a slow hand moves.
pub const POINTER_STEP: i32 = 4;

/// A finger's step on the touchpad, in its units: 2 mm.
pub const TOUCHPAD_STEP: i32 = 24;

/// The finger's moves made before the measured ones, so that libinput's
/// touch is begun and its motion history filled.
pub const TOUCHPAD_WARMING: u32 = 5;

/// The device a claim injects with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device {
    /// The virtual pointer.
    Pointer,
    /// The virtual touchpad.
    Touchpad,
}

impl Device {
    /// The word it is said with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Pointer => "pointer",
            Self::Touchpad => "touchpad",
        }
    }
}

/// Why the session was not driven.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The frame recorder failed.
    #[error("the kernel's frame recorder failed")]
    Recorder(#[from] tracefs::Error),
    /// The vblank interrupt could not be kept on for the recording: its
    /// delay could not be read or written.
    #[error("the vblank interrupt could not be kept on for the recording")]
    NotKeptOn(#[from] crate::machine::Error),
    /// The vblank interrupt's delay, kept 0 for a recording, could not be
    /// written back: the machine is left with the interrupt on until it is.
    #[error(
        "the vblank interrupt's delay could not be written back to {found} ({}): it stays on",
        VBLANK_OFF_DELAY
    )]
    LeftOn {
        /// The delay the recording found.
        found: i64,
        /// Why it could not be written.
        source: crate::machine::Error,
    },
    /// The injector failed.
    #[error("the injector failed")]
    Injector(#[from] input::Error),
    /// sysfs names no event node for the device.
    #[error("/sys/class/input/{0} names no event node")]
    NoNode(String),
    /// No compositor opened the device's node in time.
    #[error("no compositor opened {node} within {} s", ATTACHING.as_secs())]
    Unread {
        /// The node.
        node: String,
    },
    /// A step or a key was asked of no device.
    #[error("no device is attached")]
    Detached,
    /// The monotonic clock was not read, or its wait not made.
    #[error("the monotonic clock's {what} failed")]
    Clock {
        /// What of it.
        what: &'static str,
        /// What the kernel answered.
        #[source]
        source: Errno,
    },
    /// A folder's listing could not be heard.
    #[error("{} could not be watched", path.display())]
    Watched {
        /// The folder.
        path: PathBuf,
        /// What the kernel answered.
        #[source]
        source: Errno,
    },
    /// A listing was waited for with nothing watched.
    #[error("no folder is watched")]
    Unwatched,
}

impl Error {
    /// Whether what the claim needs is not there -- no `/dev/uinput` to make
    /// a device by, no compositor that reads one -- so that the claim is
    /// unmet rather than its run invalid (decision 0263).
    #[must_use]
    pub const fn absent(&self) -> bool {
        matches!(
            self,
            Self::Injector(input::Error::Opened { .. }) | Self::Unread { .. } | Self::NotKeptOn(_)
        )
    }
}

/// What every claim that injects does to the machine.
pub trait Drive {
    /// The attached devices taken away; a finger on the touchpad lifted
    /// first.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] where the finger was not lifted.
    fn detach(&mut self) -> Result<(), Error>;

    /// A wait of `duration`.
    fn pause(&mut self, duration: Duration);
}

/// What a claim that moves the pointer does to the machine.
pub trait Pointing: Drive {
    /// `device` made and read by the compositor: its event node.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`] or [`Error::Unread`].
    fn attach(&mut self, device: Device) -> Result<String, Error>;

    /// The attached device's step `index`: back and forth about where it
    /// began, each step to a place the one before it was not, so that every
    /// step is an event the kernel passes on.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] or [`Error::Detached`].
    fn step(&mut self, index: u32) -> Result<(), Error>;
}

/// The virtual pointer attached through `drive`, moved `motions` times
/// `gap` apart and taken away, so that the compositor draws and shows it
/// ([`crate::claims::gpu`], [`crate::claims::cursor`]). Where that failed,
/// the claim's verdict and why: unmet where what it needs is not there
/// ([`Error::absent`]), the run invalid otherwise.
///
/// # Errors
///
/// The verdict and the reason, as above.
pub fn pointer_moved(
    drive: &mut impl Pointing,
    motions: u32,
    gap: Duration,
) -> Result<(), (crate::record::Verdict, String)> {
    use crate::record::Verdict;
    if let Err(error) = drive.attach(Device::Pointer) {
        let verdict = if error.absent() {
            Verdict::Unmet
        } else {
            Verdict::Invalid
        };
        return Err((
            verdict,
            format!(
                "the virtual pointer was not attached: {}",
                atomos_error::said(&error)
            ),
        ));
    }
    let stepped = (0..motions).try_for_each(|index| {
        drive.pause(gap);
        drive.step(index)
    });
    let detached = drive.detach();
    stepped.and(detached).map_err(|error| {
        (
            Verdict::Invalid,
            format!(
                "the pointer's motions were not injected: {}",
                atomos_error::said(&error)
            ),
        )
    })
}

/// What a claim that plays a touchpad's gestures does to the machine.
pub trait Touching: Drive {
    /// The touchpad made and read by the compositor, no finger on it yet:
    /// its event node.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`] or [`Error::Unread`].
    fn attach_touchpad(&mut self) -> Result<String, Error>;

    /// A frame of the touchpad's fingers, `events`, sent.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] or [`Error::Detached`].
    fn touch(&mut self, events: &[Event]) -> Result<(), Error>;
}

/// What a claim that presses keys does to the machine.
pub trait Typing: Drive {
    /// The keyboard made and read by the compositor: its event node.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`] or [`Error::Unread`].
    fn attach_keyboard(&mut self) -> Result<String, Error>;

    /// The keyboard's key `code` pressed, or let go.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] or [`Error::Detached`].
    fn press(&mut self, code: u16, pressed: bool) -> Result<(), Error>;
}

/// What a claim that places the pointer on a pixel and holds its button
/// does to the machine.
pub trait Placing: Drive {
    /// The placing pointer made over a logical space `width` by `height`
    /// and read by the compositor: its event node.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`] or [`Error::Unread`].
    fn attach_placing(&mut self, width: u32, height: u32) -> Result<String, Error>;

    /// The placing pointer put at the logical pixel `x`, `y`.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] or [`Error::Detached`].
    fn place(&mut self, x: i32, y: i32) -> Result<(), Error>;

    /// Its left button pressed, or let go.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] or [`Error::Detached`].
    fn hold(&mut self, pressed: bool) -> Result<(), Error>;
}

/// What a claim that times its steps by the display's blanks does: reads
/// the trace recorded so far, in which the blanks are, and the monotonic
/// clock they are stamped by (DRM's, the trace's `mono`), and waits for a
/// moment of that clock.
pub trait Timing: Recording {
    /// The trace as far as it is recorded, its stop not in it.
    ///
    /// # Errors
    ///
    /// [`Error::Recorder`].
    fn so_far(&mut self) -> Result<String, Error>;

    /// The monotonic clock now, in nanoseconds.
    ///
    /// # Errors
    ///
    /// [`Error::Clock`].
    fn monotonic_ns(&mut self) -> Result<i64, Error>;

    /// A wait until the monotonic clock reads `at_ns`: at once where it
    /// has.
    ///
    /// # Errors
    ///
    /// [`Error::Clock`].
    fn wait_until(&mut self, at_ns: i64) -> Result<(), Error>;
}

/// What a claim that waits for a program to list a folder does.
pub trait Watching {
    /// `folder` watched from now on: the listings it is opened and closed
    /// for, by any program, are heard.
    ///
    /// # Errors
    ///
    /// [`Error::Watched`].
    fn watch(&mut self, folder: &Path) -> Result<(), Error>;

    /// Whether a listing of the watched folder -- the folder opened, then
    /// closed -- was heard since it was watched or since the last listing
    /// this answered for, waiting at most `within` for one.
    ///
    /// # Errors
    ///
    /// [`Error::Unwatched`], or [`Error::Watched`] where the watch could
    /// not be read.
    fn listed(&mut self, within: Duration) -> Result<bool, Error>;
}

/// Which blanks a recording holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blanks {
    /// Those the machine's vblank interrupt delivers as it is set: what a
    /// person's machine does, for a measure of what they get.
    Found,
    /// Every one: the interrupt kept on for the recording's span, decision
    /// 0225's precondition for counting dropped frames.
    Every,
}

/// What a claim that injects and records the frames does to the machine.
pub trait Recording: Drive {
    /// The frame recorder started, holding `blanks`.
    ///
    /// # Errors
    ///
    /// [`Error::Recorder`]; for [`Blanks::Every`] [`Error::NotKeptOn`],
    /// or [`Error::LeftOn`] where the recorder failed and the delay
    /// could not be written back either.
    fn record(&mut self, blanks: Blanks) -> Result<(), Error>;

    /// `marker` written into the recording.
    ///
    /// # Errors
    ///
    /// [`Error::Recorder`].
    fn mark(&mut self, marker: &Marker) -> Result<(), Error>;

    /// The recording stopped and taken away, and its trace.
    ///
    /// # Errors
    ///
    /// [`Error::Recorder`] where the trace was not read, [`Error::LeftOn`]
    /// where the vblank interrupt's delay was not written back.
    fn recorded(&mut self) -> Result<String, Error>;
}

/// The touchpad's step `index`: its finger's offset from where it went
/// down, `step` out on an even index and back on an odd one -- never where
/// the step before it was, as long as the indices follow on: the kernel
/// passes on no absolute value that did not change, so a step to the same
/// place would be no event at all.
#[must_use]
pub const fn offset(index: u32, step: i32) -> i32 {
    if index.is_multiple_of(2) { step } else { 0 }
}

/// The pointer's step `index`: `step` one way on an even index, back on
/// an odd one, so that it stays where it was.
#[must_use]
pub const fn motion(index: u32, step: i32) -> i32 {
    if index.is_multiple_of(2) { step } else { -step }
}

/// The node `/dev/input/eventN` of the input device `system_name`
/// (`inputN`), as sysfs names it under `/sys/class/input/<system_name>`.
#[must_use]
pub fn event_node(machine: &Machine, system_name: &str) -> Option<String> {
    machine
        .names(&format!("/sys/class/input/{system_name}"))
        .into_iter()
        .find(|name| name.starts_with("event"))
        .map(|name| format!("/dev/input/{name}"))
}

/// Whether a compositor of `machine` holds `node` open.
#[must_use]
pub fn compositor_reads(machine: &Machine, node: &str) -> bool {
    session::compositors(machine).into_iter().any(|pid| {
        let descriptors = format!("/proc/{pid}/fd");
        machine.names(&descriptors).into_iter().any(|descriptor| {
            std::fs::read_link(machine.path(&format!("{descriptors}/{descriptor}")))
                .is_ok_and(|target| target.as_os_str() == node)
        })
    })
}

/// The machine driven: its tracefs, its devices made by `maker`, its
/// waits by `pace`; the keys and the button it holds, and the folder it
/// watches.
#[derive(Debug)]
pub struct Hardware<'a, M: Maker, P: Pace> {
    machine: &'a Machine,
    tracefs: Tracefs,
    maker: M,
    pace: P,
    attached: Option<(Device, M::Made)>,
    keyboard: Option<M::Made>,
    placing: Option<M::Made>,
    /// The keyboard's keys held, in the order they were pressed.
    keys_held: Vec<u16>,
    /// Whether the placing pointer's button is held.
    button_held: bool,
    /// The inotify descriptor of the watched folder, and the epoll
    /// instance it is waited on through.
    watched: Option<Watch>,
    /// The vblank interrupt's delay found before a recording that set it
    /// to 0, to be written back after it.
    off_delay: Option<i64>,
}

/// A folder watched: its inotify descriptor, the epoll instance its
/// events are waited for through, what was heard of it and not yet
/// answered for, and where it is.
#[derive(Debug)]
struct Watch {
    inotify: OwnedFd,
    epoll: OwnedFd,
    heard: Heard,
    folder: PathBuf,
}

/// What a watched folder's events said of its listings: whether it is
/// open now, and how many listings ended unanswered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Heard {
    /// The folder's openings not yet closed.
    pub open: u32,
    /// Its listings ended -- an opening closed -- not yet answered for.
    pub listings: u32,
}

/// `IN_ISDIR`: an inotify event of the watched directory itself, or of one
/// within it, that is a directory.
const IS_DIRECTORY: u32 = 0x4000_0000;

/// The length of an inotify event's fixed part (`struct inotify_event`):
/// the watch, the mask, the cookie and the name's length, four bytes each.
const EVENT_HEAD: usize = 16;

impl Heard {
    /// What `bytes`, events an inotify descriptor read of a watched
    /// folder, add: an opening of the folder itself -- an event without a
    /// name -- counted open, its closing a listing ended. Events of the
    /// files within it, which name them, are passed over, and so is a
    /// tail too short for its event, which the kernel never writes.
    #[must_use]
    pub fn after(mut self, bytes: &[u8]) -> Self {
        let mut rest = bytes;
        while rest.len() >= EVENT_HEAD {
            let word = |at: usize| {
                u32::from_ne_bytes([rest[at], rest[at + 1], rest[at + 2], rest[at + 3]])
            };
            let (mask, length) = (word(4), word(12));
            let named = length > 0;
            let mask = mask & !IS_DIRECTORY;
            if !named && mask & WatchFlags::OPEN.bits() != 0 {
                self.open = self.open.saturating_add(1);
            }
            if !named && mask & WatchFlags::CLOSE_NOWRITE.bits() != 0 && self.open > 0 {
                self.open -= 1;
                self.listings = self.listings.saturating_add(1);
            }
            let next = EVENT_HEAD.saturating_add(usize::try_from(length).unwrap_or(usize::MAX));
            rest = rest.get(next..).unwrap_or_default();
        }
        self
    }
}

/// `nanoseconds` of the monotonic clock as the kernel takes a moment.
const fn moment(nanoseconds: i64) -> Timespec {
    let nanoseconds = if nanoseconds < 1 { 1 } else { nanoseconds };
    Timespec {
        tv_sec: nanoseconds / 1_000_000_000,
        tv_nsec: nanoseconds % 1_000_000_000,
    }
}

impl<'a, M: Maker, P: Pace> Hardware<'a, M, P> {
    /// `machine` driven by `maker` and `pace`.
    pub fn new(machine: &'a Machine, maker: M, pace: P) -> Self {
        Self {
            machine,
            tracefs: Tracefs::new(machine.path(tracefs::ROOT)),
            maker,
            pace,
            attached: None,
            keyboard: None,
            placing: None,
            keys_held: Vec::new(),
            button_held: false,
            watched: None,
            off_delay: None,
        }
    }

    /// The vblank interrupt kept on for a recording: its delay written 0
    /// where it is not, the value found kept to be written back.
    fn blanks_kept(&mut self) -> Result<(), Error> {
        let found = self.machine.integer(VBLANK_OFF_DELAY)?;
        if found != 0 {
            self.machine.write(VBLANK_OFF_DELAY, "0")?;
            self.off_delay = Some(found);
        }
        Ok(())
    }

    /// The vblank interrupt's delay written back as a recording found it.
    fn blanks_let_go(&mut self) -> Result<(), Error> {
        match self.off_delay.take() {
            Some(found) => self
                .machine
                .write(VBLANK_OFF_DELAY, &found.to_string())
                .map_err(|source| Error::LeftOn { found, source }),
            None => Ok(()),
        }
    }

    /// Where the machine's tracefs is.
    #[must_use]
    pub fn tracefs_root(&self) -> PathBuf {
        self.machine.path(tracefs::ROOT)
    }

    /// The attached device, or [`Error::Detached`].
    fn device(&self) -> Result<&(Device, M::Made), Error> {
        self.attached.as_ref().ok_or(Error::Detached)
    }

    /// The device `description` describes, made and read by the
    /// compositor, and its event node.
    fn made(&mut self, description: &Description) -> Result<(M::Made, String), Error> {
        let made = self.maker.make(description)?;
        let system_name = made.system_name()?;
        let node = event_node(self.machine, &system_name).ok_or(Error::NoNode(system_name))?;
        let mut waited = Duration::ZERO;
        while !compositor_reads(self.machine, &node) {
            if waited >= ATTACHING {
                return Err(Error::Unread { node });
            }
            self.pace.pause(POLL);
            waited += POLL;
        }
        Ok((made, node))
    }
}

impl<M: Maker, P: Pace> Drive for Hardware<'_, M, P> {
    fn detach(&mut self) -> Result<(), Error> {
        // Every key and the button let go first, each whatever the one
        // before it answered; the first refusal is said.
        let mut let_go: Result<(), Error> = Ok(());
        if let Some(keyboard) = self.keyboard.take() {
            for code in std::mem::take(&mut self.keys_held).into_iter().rev() {
                let_go = let_go.and(keyboard.emit(&input::key(code, false)).map_err(Error::from));
            }
        }
        if let Some(placing) = self.placing.take()
            && std::mem::take(&mut self.button_held)
        {
            let_go = let_go.and(
                placing
                    .emit(&input::key(BUTTON_LEFT, false))
                    .map_err(Error::from),
            );
        }
        self.watched = None;
        let lifted = match self.attached.take() {
            Some((Device::Touchpad, made)) => made.emit(&input::touch_ended()).map_err(Error::from),
            _ => Ok(()),
        };
        let_go.and(lifted)
    }

    fn pause(&mut self, duration: Duration) {
        self.pace.pause(duration);
    }
}

impl<M: Maker, P: Pace> Pointing for Hardware<'_, M, P> {
    fn attach(&mut self, device: Device) -> Result<String, Error> {
        let description = match device {
            Device::Pointer => input::pointer_description(),
            Device::Touchpad => input::touchpad_description(),
        };
        let (made, node) = self.made(&description)?;
        if device == Device::Touchpad {
            made.emit(&input::touch_begun(
                1,
                TOUCHPAD_WIDTH / 2,
                TOUCHPAD_HEIGHT / 2,
            ))?;
        }
        self.attached = Some((device, made));
        Ok(node)
    }

    fn step(&mut self, index: u32) -> Result<(), Error> {
        let (device, made) = self.device()?;
        let events = match device {
            Device::Pointer => input::motion(motion(index, POINTER_STEP), 0),
            Device::Touchpad => input::touch_moved(
                TOUCHPAD_WIDTH / 2 + offset(index, TOUCHPAD_STEP),
                TOUCHPAD_HEIGHT / 2,
            ),
        };
        Ok(made.emit(&events)?)
    }
}

impl<M: Maker, P: Pace> Touching for Hardware<'_, M, P> {
    fn attach_touchpad(&mut self) -> Result<String, Error> {
        let (made, node) = self.made(&input::touchpad_description())?;
        self.attached = Some((Device::Touchpad, made));
        Ok(node)
    }

    fn touch(&mut self, events: &[Event]) -> Result<(), Error> {
        let (_, made) = self.device()?;
        Ok(made.emit(events)?)
    }
}

impl<M: Maker, P: Pace> Typing for Hardware<'_, M, P> {
    fn attach_keyboard(&mut self) -> Result<String, Error> {
        let (made, node) = self.made(&input::keyboard_description())?;
        self.keyboard = Some(made);
        Ok(node)
    }

    fn press(&mut self, code: u16, pressed: bool) -> Result<(), Error> {
        let keyboard = self.keyboard.as_ref().ok_or(Error::Detached)?;
        keyboard.emit(&input::key(code, pressed))?;
        self.keys_held.retain(|held| *held != code);
        if pressed {
            self.keys_held.push(code);
        }
        Ok(())
    }
}

impl<M: Maker, P: Pace> Placing for Hardware<'_, M, P> {
    fn attach_placing(&mut self, width: u32, height: u32) -> Result<String, Error> {
        let (made, node) = self.made(&input::placing_description(width, height))?;
        self.placing = Some(made);
        Ok(node)
    }

    fn place(&mut self, x: i32, y: i32) -> Result<(), Error> {
        let placing = self.placing.as_ref().ok_or(Error::Detached)?;
        Ok(placing.emit(&input::placed(x, y))?)
    }

    fn hold(&mut self, pressed: bool) -> Result<(), Error> {
        let placing = self.placing.as_ref().ok_or(Error::Detached)?;
        placing.emit(&input::key(BUTTON_LEFT, pressed))?;
        self.button_held = pressed;
        Ok(())
    }
}

/// [`Error::Clock`] of `what`, as the kernel answered.
fn clock(what: &'static str) -> impl FnOnce(Errno) -> Error {
    move |source| Error::Clock { what, source }
}

/// [`Error::Watched`] of the folder at `path`, as the kernel answered.
fn watched(path: &Path) -> impl Fn(Errno) -> Error + '_ {
    move |source| Error::Watched {
        path: path.to_path_buf(),
        source,
    }
}

/// A wait a signal ended ([`Errno::INTR`]) as one that heard nothing: the
/// time left is waited again; any other answer of the kernel as it is.
fn interrupted(source: Errno) -> Result<usize, Errno> {
    if source == Errno::INTR {
        Ok(0)
    } else {
        Err(source)
    }
}

impl<M: Maker, P: Pace> Timing for Hardware<'_, M, P> {
    fn so_far(&mut self) -> Result<String, Error> {
        Ok(self.tracefs.so_far()?)
    }

    fn monotonic_ns(&mut self) -> Result<i64, Error> {
        let now = time::clock_gettime(ClockId::Monotonic).map_err(clock("reading"))?;
        Ok(now
            .tv_sec
            .saturating_mul(1_000_000_000)
            .saturating_add(now.tv_nsec))
    }

    fn wait_until(&mut self, at_ns: i64) -> Result<(), Error> {
        // A timer of the clock's own, read once it expired: a sleep's
        // length would end by the timer slack of the thread, an absolute
        // expiry ends at the moment (measurement 0137).
        let timer = time::timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::CLOEXEC)
            .map_err(clock("timer"))?;
        time::timerfd_settime(
            &timer,
            TimerfdTimerFlags::ABSTIME,
            &Itimerspec {
                it_interval: Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: moment(at_ns),
            },
        )
        .map_err(clock("timer's setting"))?;
        // The count of expiries, eight bytes: a read of the timer gives
        // them whole or not at all (timerfd_create(2)).
        let mut expiries = [0_u8; 8];
        io::retry_on_intr(|| io::read(&timer, &mut expiries)).map_err(clock("wait"))?;
        Ok(())
    }
}

impl<M: Maker, P: Pace> Watching for Hardware<'_, M, P> {
    fn watch(&mut self, folder: &Path) -> Result<(), Error> {
        let path = self.machine.path(&folder.to_string_lossy());
        let failed = watched(&path);
        let inotify =
            inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).map_err(&failed)?;
        inotify::add_watch(
            &inotify,
            path.as_path(),
            WatchFlags::OPEN | WatchFlags::CLOSE_NOWRITE,
        )
        .map_err(&failed)?;
        let epoll = epoll::create().map_err(&failed)?;
        epoll::add(
            &epoll,
            &inotify,
            epoll::Event {
                flags: EventFlags::IN,
                data: 0,
            },
        )
        .map_err(&failed)?;
        self.watched = Some(Watch {
            inotify,
            epoll,
            heard: Heard::default(),
            folder: path.clone(),
        });
        Ok(())
    }

    fn listed(&mut self, within: Duration) -> Result<bool, Error> {
        let watch = self.watched.as_mut().ok_or(Error::Unwatched)?;
        let folder = watch.folder.clone();
        let failed = watched(&folder);
        let mut events = Events::with_capacity(1);
        let mut left = within;
        loop {
            if watch.heard.listings > 0 {
                watch.heard.listings -= 1;
                return Ok(true);
            }
            let began = std::time::Instant::now();
            let ready = epoll::wait(&watch.epoll, &mut events, Some(&Timespec::from(left)))
                .or_else(interrupted)
                .map_err(&failed)?;
            if ready > 0 {
                let mut bytes = vec![0_u8; 4_096];
                let read = io::read(&watch.inotify, &mut bytes).map_err(&failed)?;
                watch.heard = watch.heard.after(&bytes[..read]);
            }
            let spent = began.elapsed();
            if spent >= left && watch.heard.listings == 0 {
                return Ok(false);
            }
            left = left.saturating_sub(spent);
        }
    }
}

impl<M: Maker, P: Pace> Recording for Hardware<'_, M, P> {
    fn record(&mut self, blanks: Blanks) -> Result<(), Error> {
        let kept = match blanks {
            Blanks::Found => Ok(()),
            Blanks::Every => self.blanks_kept(),
        };
        let started = kept.and_then(|()| self.tracefs.start(BUFFER_KIB).map_err(Error::from));
        // The failure answered is the first, unless the delay could not be
        // written back after it: a machine left changed is the graver.
        started.map_err(|failed| self.blanks_let_go().err().unwrap_or(failed))
    }

    fn mark(&mut self, marker: &Marker) -> Result<(), Error> {
        Ok(self.tracefs.mark(marker)?)
    }

    fn recorded(&mut self) -> Result<String, Error> {
        // A teardown that failed leaves the trace without its stop mark,
        // which makes it invalid where it is judged; the next start takes
        // away what it left. The vblank interrupt's delay is written back
        // whatever the trace, and a failure to is the run's.
        let trace = self.tracefs.stop().trace;
        self.blanks_let_go()?;
        Ok(trace?)
    }
}

impl<M: Maker, P: Pace> Drop for Hardware<'_, M, P> {
    /// A recording left without its end -- a claim that panicked inside
    /// it -- writes the delay back all the same; there is no one left to
    /// answer a failure to.
    fn drop(&mut self) {
        let _ = self.blanks_let_go();
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_frametrace::marker::{Input, Marker};
    use atomos_syscall::uinput::{
        BUTTON_LEFT, Description, Event, KEY_LEFT_META, KEY_LEFT_SHIFT, KEY_TAB, Kind,
        MULTITOUCH_TRACKING_ID, RELATIVE_X,
    };
    use atomos_syscall_process::Errno;

    use super::{
        ATTACHING, Blanks, Device, Drive, Error, Hardware, Heard, POINTER_STEP, Placing, Pointing,
        Recording, Timing, Touching, Typing, VBLANK_OFF_DELAY, Watching, compositor_reads,
        event_node, motion, offset,
    };
    use crate::input::{self, Emitter, Maker};
    use crate::machine::Machine;
    use crate::pace::Pace;
    use crate::session::COMPOSITOR;

    /// What the kept devices sent, frame by frame.
    type Sent = Rc<RefCell<Vec<Vec<Event>>>>;

    /// A device that keeps what it sent, named `input9`.
    #[derive(Debug)]
    struct Kept(Sent, bool);

    impl Emitter for Kept {
        fn emit(&self, events: &[Event]) -> Result<(), input::Error> {
            self.0.borrow_mut().push(events.to_vec());
            Ok(())
        }

        fn system_name(&self) -> Result<String, input::Error> {
            if self.1 {
                Ok("input9".to_owned())
            } else {
                Err(input::Error::Named(Errno::NOTTY))
            }
        }
    }

    /// A maker of kept devices.
    #[derive(Debug, Default)]
    struct Keeping(Sent, bool);

    impl Maker for Keeping {
        type Made = Kept;

        fn make(&self, _description: &Description) -> Result<Kept, input::Error> {
            Ok(Kept(Rc::clone(&self.0), !self.1))
        }
    }

    /// A clock that counts the pauses made of it, and on the `open`th lays
    /// the compositor's descriptor of the node.
    #[derive(Debug)]
    struct Counting {
        pauses: u32,
        open: u32,
        machine: Machine,
    }

    impl Pace for Counting {
        fn now(&mut self) -> i64 {
            0
        }

        fn pause(&mut self, _duration: Duration) {
            self.pauses += 1;
            if self.pauses == self.open {
                std::os::unix::fs::symlink(
                    "/dev/input/event21",
                    self.machine.path("/proc/2999/fd/14"),
                )
                .expect("linked");
            }
        }
    }

    /// A machine whose compositor runs as 2999, and whose device input9
    /// has the node event21.
    fn machine() -> (tempfile::TempDir, Machine) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/proc/2999/fd")).expect("laid out");
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/2999/exe")).expect("linked");
        std::os::unix::fs::symlink("/dev/input/event3", machine.path("/proc/2999/fd/10"))
            .expect("linked");
        std::fs::create_dir_all(machine.path("/sys/class/input/input9/event21")).expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/class/input/input9/capabilities"))
            .expect("laid out");
        (directory, machine)
    }

    #[test]
    fn a_device_s_node_is_the_event_directory_sysfs_names_beneath_it() {
        let (_directory, machine) = machine();
        assert_eq!(
            event_node(&machine, "input9").as_deref(),
            Some("/dev/input/event21")
        );
        assert_eq!(event_node(&machine, "input10"), None);
        assert!(compositor_reads(&machine, "/dev/input/event3"));
        assert!(!compositor_reads(&machine, "/dev/input/event21"));
    }

    #[test]
    fn a_pointer_is_attached_once_the_compositor_reads_it_and_steps_back_and_forth() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let pace = Counting {
            pauses: 0,
            open: 3,
            machine: machine.clone(),
        };
        let mut hardware = Hardware::new(&machine, Keeping(Rc::clone(&sent), false), pace);
        assert!(matches!(hardware.step(0), Err(Error::Detached)));
        assert_eq!(
            hardware.attach(Device::Pointer).expect("attached"),
            "/dev/input/event21"
        );
        assert_eq!(hardware.pace.pauses, 3);
        assert_eq!(hardware.pace.now(), 0);
        hardware.step(0).expect("stepped");
        hardware.step(1).expect("stepped");
        hardware.pause(Duration::from_millis(1));
        hardware.detach().expect("detached");
        let sent = sent.borrow();
        assert_eq!(
            sent.iter()
                .map(|events| events[0].value)
                .collect::<Vec<_>>(),
            [POINTER_STEP, -POINTER_STEP]
        );
        assert!(
            sent.iter()
                .all(|events| events[0].kind == Kind::Relative && events[0].code == RELATIVE_X)
        );
        assert_eq!(hardware.pace.pauses, 4);
        assert!(matches!(hardware.step(2), Err(Error::Detached)));
    }

    #[test]
    fn a_touchpad_s_finger_goes_down_moves_and_is_lifted() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let pace = Counting {
            pauses: 0,
            open: 1,
            machine: machine.clone(),
        };
        let mut hardware = Hardware::new(&machine, Keeping(Rc::clone(&sent), false), pace);
        hardware.attach(Device::Touchpad).expect("attached");
        hardware.step(0).expect("stepped");
        hardware.step(1).expect("stepped");
        hardware.detach().expect("detached");
        let sent = sent.borrow();
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[0], input::touch_begun(1, 600, 400));
        assert_eq!(sent[1], input::touch_moved(624, 400));
        assert_eq!(sent[2], input::touch_moved(600, 400));
        assert_eq!(sent[3], input::touch_ended());
        assert!(
            sent[3]
                .iter()
                .any(|event| event.code == MULTITOUCH_TRACKING_ID && event.value == -1)
        );
        assert_eq!((offset(0, 24), offset(1, 24)), (24, 0));
        assert_eq!((motion(0, 4), motion(1, 4)), (4, -4));
    }

    /// The touchpad attached with no finger on it, a frame of fingers sent
    /// as it is given, and the fingers lifted as it goes; asked of no
    /// touchpad, a frame is refused.
    ///
    /// Verifies: M22.425. Technique: state-transition. Oracle: the frames
    /// asked.
    #[test]
    fn a_touchpad_attached_untouched_sends_the_frames_it_is_given() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let pace = Counting {
            pauses: 0,
            open: 1,
            machine: machine.clone(),
        };
        let mut hardware = Hardware::new(&machine, Keeping(Rc::clone(&sent), false), pace);
        let frame = input::fingers_down(1, &[(500, 400), (700, 400)]);
        assert!(matches!(hardware.touch(&frame), Err(Error::Detached)));
        hardware.attach_touchpad().expect("attached");
        assert!(sent.borrow().is_empty(), "a finger went down unasked");
        hardware.touch(&frame).expect("sent");
        hardware.detach().expect("detached");
        let sent = sent.borrow();
        assert_eq!(sent.as_slice(), [frame, input::touch_ended()]);
    }

    /// A key is pressed and let go on the keyboard alone: asked of no
    /// keyboard, it is refused, and the keyboard goes with the others.
    #[test]
    fn a_keyboard_is_attached_once_the_compositor_reads_it_and_its_keys_are_pressed() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let pace = Counting {
            pauses: 0,
            open: 2,
            machine: machine.clone(),
        };
        let mut hardware = Hardware::new(&machine, Keeping(Rc::clone(&sent), false), pace);
        assert!(matches!(
            hardware.press(KEY_TAB, true),
            Err(Error::Detached)
        ));
        assert_eq!(
            hardware.attach_keyboard().expect("attached"),
            "/dev/input/event21"
        );
        assert_eq!(hardware.pace.pauses, 2);
        hardware.press(KEY_TAB, true).expect("pressed");
        hardware.press(KEY_TAB, false).expect("let go");
        assert!(matches!(hardware.step(0), Err(Error::Detached)));
        hardware.detach().expect("detached");
        assert_eq!(
            *sent.borrow(),
            [input::key(KEY_TAB, true), input::key(KEY_TAB, false)]
        );
        assert!(matches!(
            hardware.press(KEY_TAB, false),
            Err(Error::Detached)
        ));
    }

    #[test]
    fn a_device_no_compositor_reads_is_given_up_after_its_deadline() {
        let (_directory, machine) = machine();
        let pace = Counting {
            pauses: 0,
            open: 0,
            machine: machine.clone(),
        };
        let mut hardware = Hardware::new(&machine, Keeping::default(), pace);
        let unread = hardware.attach(Device::Pointer).expect_err("unread");
        assert_eq!(
            unread.to_string(),
            "no compositor opened /dev/input/event21 within 10 s"
        );
        let polls = u32::try_from(ATTACHING.as_millis() / super::POLL.as_millis()).expect("few");
        assert_eq!(hardware.pace.pauses, polls);
        // A device sysfs names no node for, and one whose name is not read.
        std::fs::remove_dir(machine.path("/sys/class/input/input9/event21")).expect("removed");
        let nameless = hardware.attach(Device::Pointer).expect_err("no node");
        assert_eq!(
            nameless.to_string(),
            "/sys/class/input/input9 names no event node"
        );
        let mut unnamed = Hardware::new(
            &machine,
            Keeping(Sent::default(), true),
            Counting {
                pauses: 0,
                open: 0,
                machine: machine.clone(),
            },
        );
        assert!(matches!(
            unnamed.attach(Device::Touchpad),
            Err(Error::Injector(input::Error::Named(Errno::NOTTY)))
        ));
        assert_eq!(Device::Pointer.word(), "pointer");
        assert_eq!(Device::Touchpad.word(), "touchpad");
    }

    #[test]
    fn a_machine_without_uinput_or_a_compositor_that_reads_lacks_what_the_claim_needs() {
        let opened = Error::Injector(input::Error::Opened {
            path: "/dev/uinput".into(),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        });
        assert!(opened.absent());
        assert!(
            Error::Unread {
                node: "/dev/input/event21".to_owned()
            }
            .absent()
        );
        assert!(!Error::Injector(input::Error::Sent(Errno::IO)).absent());
        assert!(!Error::NoNode("input9".to_owned()).absent());
        assert!(!Error::Detached.absent());
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn no_step_goes_where_the_step_before_it_went(index in 0_u32..1_000_000, step in 1_i32..100) {
            proptest::prop_assert_ne!(offset(index, step), offset(index + 1, step));
            proptest::prop_assert_ne!(motion(index, step), motion(index + 1, step));
        }
    }

    #[test]
    fn the_recorder_writes_into_the_machine_s_tracefs() {
        let (_directory, machine) = machine();
        let mut hardware = Hardware::new(
            &machine,
            Keeping::default(),
            Counting {
                pauses: 0,
                open: 0,
                machine: machine.clone(),
            },
        );
        let root = hardware.tracefs_root();
        // The kernel's default delay: the interrupt goes off.
        let delay = machine.path(VBLANK_OFF_DELAY);
        std::fs::create_dir_all(delay.parent().expect("a directory")).expect("laid out");
        std::fs::write(&delay, "5000\n").expect("written");
        // No tracefs: the first file is said, and the delay written back.
        let refused = hardware.record(Blanks::Every).expect_err("no tracefs");
        assert!(matches!(refused, Error::Recorder(_)));
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "5000");
        assert!(matches!(
            hardware.mark(&Marker::Input(Input::Motion)),
            Err(Error::Recorder(_))
        ));
        assert!(matches!(hardware.recorded(), Err(Error::Recorder(_))));
        // A tracefs laid out as the kernel's, its files plain: each is
        // written as the recorder writes it, and the trace read back.
        std::fs::create_dir_all(&root).expect("laid out");
        for event in atomos_frametrace::tracefs::EVENTS {
            std::fs::create_dir_all(root.join("events").join(event)).expect("laid out");
        }
        for file in [
            "tracing_on",
            "current_tracer",
            "trace_clock",
            "buffer_size_kb",
            "kprobe_events",
            "trace",
            "trace_marker",
            "free_buffer",
        ] {
            std::fs::write(root.join(file), "").expect("written");
        }
        for event in atomos_frametrace::tracefs::EVENTS {
            std::fs::write(root.join("events").join(event).join("enable"), "").expect("written");
        }
        hardware.record(Blanks::Every).expect("started");
        // The interrupt kept on while it records.
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "0");
        hardware
            .mark(&Marker::Input(Input::Motion))
            .expect("marked");
        assert_eq!(
            std::fs::read_to_string(root.join("trace_marker")).expect("marked"),
            "frametrace input motion\n"
        );
        std::fs::write(root.join("trace"), "the trace").expect("written");
        assert_eq!(hardware.recorded().expect("read"), "the trace");
        // And as it was found once it is done.
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "5000");
        // A recording of the blanks as found leaves the delay alone.
        std::fs::write(&delay, "5000\n").expect("written");
        hardware.record(Blanks::Found).expect("started");
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "5000\n");
        std::fs::write(root.join("trace"), "the trace").expect("written");
        assert_eq!(hardware.recorded().expect("read"), "the trace");
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "5000\n");
        assert_eq!(
            Error::Recorder(
                atomos_frametrace::tracefs::Tracefs::new(root.join("none"))
                    .mark(&Marker::Start)
                    .expect_err("none")
            )
            .to_string(),
            "the kernel's frame recorder failed"
        );
        assert_eq!(Error::Detached.to_string(), "no device is attached");
        // The trace so far is read without stopping the recording.
        std::fs::write(root.join("trace"), "so far").expect("written");
        assert_eq!(hardware.so_far().expect("read"), "so far");
        std::fs::remove_file(root.join("trace")).expect("removed");
        assert!(matches!(hardware.so_far(), Err(Error::Recorder(_))));
    }

    /// A hardware of the laid-out machine whose devices keep what they
    /// sent in `sent`.
    fn kept<'a>(machine: &'a Machine, sent: &Sent) -> Hardware<'a, Keeping, Counting> {
        Hardware::new(
            machine,
            Keeping(Rc::clone(sent), false),
            Counting {
                pauses: 0,
                open: 1,
                machine: machine.clone(),
            },
        )
    }

    /// The placing pointer is put on its pixels and its button held; what
    /// the keyboard and the pointer still hold is let go as they are taken
    /// away -- the keys in the other order -- and nothing else.
    #[test]
    fn the_placing_pointer_places_and_every_key_and_button_held_is_let_go_at_the_end() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let mut hardware = kept(&machine, &sent);
        assert!(matches!(hardware.place(1, 2), Err(Error::Detached)));
        assert!(matches!(hardware.hold(true), Err(Error::Detached)));
        assert_eq!(
            hardware.attach_placing(1_536, 864).expect("attached"),
            "/dev/input/event21"
        );
        hardware.attach_keyboard().expect("attached");
        hardware.place(764, 216).expect("placed");
        hardware.hold(true).expect("held");
        hardware.press(KEY_LEFT_META, true).expect("pressed");
        hardware.press(KEY_LEFT_SHIFT, true).expect("pressed");
        hardware.press(KEY_TAB, true).expect("pressed");
        hardware.press(KEY_TAB, false).expect("let go");
        hardware.detach().expect("detached");
        assert_eq!(
            *sent.borrow(),
            [
                input::placed(764, 216),
                input::key(BUTTON_LEFT, true),
                input::key(KEY_LEFT_META, true),
                input::key(KEY_LEFT_SHIFT, true),
                input::key(KEY_TAB, true),
                input::key(KEY_TAB, false),
                input::key(KEY_LEFT_SHIFT, false),
                input::key(KEY_LEFT_META, false),
                input::key(BUTTON_LEFT, false),
            ]
        );
        // Let go by the claim, nothing is let go again.
        sent.borrow_mut().clear();
        hardware.attach_placing(1_536, 864).expect("attached");
        hardware.attach_keyboard().expect("attached");
        hardware.hold(true).expect("held");
        hardware.hold(false).expect("let go");
        hardware.press(KEY_LEFT_META, true).expect("pressed");
        hardware.press(KEY_LEFT_META, false).expect("let go");
        hardware.detach().expect("detached");
        assert_eq!(sent.borrow().len(), 4);
    }

    /// The monotonic clock is read, and a wait ends once it reads the
    /// moment asked, at once for a moment past.
    #[test]
    fn a_wait_until_a_moment_ends_once_the_monotonic_clock_reads_it() {
        let (_directory, machine) = machine();
        let mut hardware = kept(&machine, &Sent::default());
        let now = hardware.monotonic_ns().expect("read");
        hardware.wait_until(now + 2_000_000).expect("waited");
        assert!(hardware.monotonic_ns().expect("read") >= now + 2_000_000);
        hardware.wait_until(now).expect("at once");
        hardware.wait_until(0).expect("at once");
        assert_eq!(
            super::clock("wait")(Errno::INTR).to_string(),
            "the monotonic clock's wait failed"
        );
    }

    /// A listing of the watched folder -- opened and closed by any
    /// program -- is heard once; none is waited out; a folder not there is
    /// not watched. The kernel queues an inotify event in the call that
    /// causes it, so what was not heard at once was never sent.
    #[test]
    fn a_folder_s_listing_is_heard_once_and_none_is_waited_out() {
        let (_directory, machine) = machine();
        std::fs::create_dir_all(machine.path("/home/ada/filesgrid")).expect("laid out");
        std::fs::write(machine.path("/home/ada/filesgrid/file 00000.txt"), "").expect("made");
        let mut hardware = kept(&machine, &Sent::default());
        assert!(matches!(
            hardware.listed(Duration::ZERO),
            Err(Error::Unwatched)
        ));
        hardware
            .watch(std::path::Path::new("/home/ada/filesgrid"))
            .expect("watched");
        assert!(!hardware.listed(Duration::ZERO).expect("nothing heard"));
        // A file of it opened is no listing of it.
        drop(
            std::fs::File::open(machine.path("/home/ada/filesgrid/file 00000.txt"))
                .expect("opened"),
        );
        assert!(!hardware.listed(Duration::ZERO).expect("nothing heard"));
        let listed = std::fs::read_dir(machine.path("/home/ada/filesgrid"))
            .expect("listed")
            .count();
        assert_eq!(listed, 1);
        assert!(
            hardware
                .listed(atomos_testkit::timeout::Timeout::Answer.duration())
                .expect("heard")
        );
        assert!(!hardware.listed(Duration::ZERO).expect("once"));
        let refused = hardware
            .watch(std::path::Path::new("/home/ada/none"))
            .expect_err("not there");
        assert!(
            refused
                .to_string()
                .ends_with("/home/ada/none could not be watched")
        );
        hardware.detach().expect("detached");
        assert!(matches!(
            hardware.listed(Duration::ZERO),
            Err(Error::Unwatched)
        ));
    }

    /// A wait a signal ended heard nothing and is waited again; any other
    /// answer of the kernel ends the listing as a fault of the watch.
    #[test]
    fn a_wait_a_signal_ended_heard_nothing_and_any_other_fault_is_said() {
        assert_eq!(super::interrupted(Errno::INTR), Ok(0));
        assert_eq!(super::interrupted(Errno::BADF), Err(Errno::BADF));
    }

    /// An inotify event as the kernel writes it: `mask`, and `name` padded
    /// to four bytes where it has one.
    fn event(mask: u32, name: &str) -> Vec<u8> {
        let padded = if name.is_empty() {
            0
        } else {
            (name.len() + 1).div_ceil(4) * 4
        };
        let mut bytes = Vec::new();
        bytes.extend(1_i32.to_ne_bytes());
        bytes.extend(mask.to_ne_bytes());
        bytes.extend(0_u32.to_ne_bytes());
        bytes.extend(u32::try_from(padded).expect("short").to_ne_bytes());
        let mut named = name.as_bytes().to_vec();
        named.resize(padded, 0);
        bytes.extend(named);
        bytes
    }

    /// The folder's own openings and closings are its listings; its files'
    /// are not, and a torn tail is passed over.
    #[test]
    fn a_listing_is_the_folder_itself_opened_and_closed() {
        let (open, closed) = (0x20 | 0x4000_0000, 0x10 | 0x4000_0000);
        let mut bytes = event(0x20, "file 00000.txt");
        bytes.extend(event(open, ""));
        bytes.extend(event(open, ""));
        bytes.extend(event(0x10, "file 00000.txt"));
        bytes.extend(event(closed, ""));
        assert_eq!(
            Heard::default().after(&bytes),
            Heard {
                open: 1,
                listings: 1
            }
        );
        // A closing heard without its opening -- the folder opened before
        // it was watched -- is no listing.
        assert_eq!(Heard::default().after(&event(closed, "")), Heard::default());
        let torn = &event(open, "")[..10];
        assert_eq!(Heard::default().after(torn), Heard::default());
    }

    /// Verifies: M22.614 (decision 0225's precondition). Technique:
    /// partition -- the vblank interrupt's delay absent, no number, 0, and
    /// not readable (the kernel's default is the recorder's own test).
    /// Oracle: the module documentation: kept on for the recording,
    /// written back after, a recording refused, the claim unmet, where it
    /// cannot be. Escape: ESC-6.
    #[test]
    fn a_recording_keeps_the_vblank_interrupt_on_and_lets_it_go_after() {
        let (_directory, machine) = machine();
        let mut hardware = Hardware::new(
            &machine,
            Keeping::default(),
            Counting {
                pauses: 0,
                open: 0,
                machine: machine.clone(),
            },
        );
        // No DRM: nothing to keep on, the claim unmet.
        let refused = hardware.record(Blanks::Every).expect_err("no delay");
        assert!(refused.absent(), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "the vblank interrupt could not be kept on for the recording"
        );
        // A delay that holds no number.
        let delay = machine.path(VBLANK_OFF_DELAY);
        std::fs::create_dir_all(delay.parent().expect("a directory")).expect("laid out");
        std::fs::write(&delay, "off\n").expect("written");
        assert!(matches!(
            hardware.record(Blanks::Every),
            Err(Error::NotKeptOn(_))
        ));
        // Kept on already: left as it is, the recording's own failure
        // answered (no tracefs here).
        std::fs::write(&delay, "0\n").expect("written");
        assert!(matches!(
            hardware.record(Blanks::Every),
            Err(Error::Recorder(_))
        ));
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "0\n");
        assert!(matches!(hardware.recorded(), Err(Error::Recorder(_))));
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "0\n");
        // A delay that cannot be read: refused, nothing recorded.
        std::fs::remove_file(&delay).expect("removed");
        std::fs::create_dir(&delay).expect("laid out");
        assert!(matches!(
            hardware.record(Blanks::Every),
            Err(Error::NotKeptOn(_))
        ));
        // Recorded as found, the delay is not even read.
        assert!(matches!(
            hardware.record(Blanks::Found),
            Err(Error::Recorder(_))
        ));
    }

    /// Verifies: M22.614. Technique: error guessing -- the delay that
    /// cannot be written back after a recording, and a recording left
    /// without its end. Oracle: the module documentation: the run fails,
    /// not as the claim unmet, saying what is left; a drive dropped writes
    /// the delay back. Escape: ESC-6.
    #[test]
    fn a_delay_not_written_back_fails_the_run_and_a_drive_dropped_writes_it_back() {
        let (_directory, machine) = machine();
        let root = machine.path(atomos_frametrace::tracefs::ROOT);
        std::fs::create_dir_all(&root).expect("laid out");
        for event in atomos_frametrace::tracefs::EVENTS {
            std::fs::create_dir_all(root.join("events").join(event)).expect("laid out");
            std::fs::write(root.join("events").join(event).join("enable"), "").expect("written");
        }
        for file in [
            "tracing_on",
            "current_tracer",
            "trace_clock",
            "buffer_size_kb",
            "kprobe_events",
            "trace",
            "trace_marker",
            "free_buffer",
        ] {
            std::fs::write(root.join(file), "").expect("written");
        }
        let delay = machine.path(VBLANK_OFF_DELAY);
        std::fs::create_dir_all(delay.parent().expect("a directory")).expect("laid out");
        std::fs::write(&delay, "5000\n").expect("written");
        let pace = || Counting {
            pauses: 0,
            open: 0,
            machine: machine.clone(),
        };
        let mut hardware = Hardware::new(&machine, Keeping::default(), pace());
        hardware.record(Blanks::Every).expect("started");
        // The delay taken away under the recording: it cannot be written
        // back, and the run says so.
        std::fs::remove_file(&delay).expect("removed");
        std::fs::create_dir(&delay).expect("laid out");
        let left = hardware.recorded().expect_err("not written back");
        assert!(
            matches!(left, Error::LeftOn { found: 5000, .. }),
            "{left:?}"
        );
        assert!(!left.absent());
        assert_eq!(
            left.to_string(),
            "the vblank interrupt's delay could not be written back to 5000 \
             (/sys/module/drm/parameters/vblankoffdelay): it stays on"
        );
        // Said once: the next end has nothing to write back.
        hardware.recorded().expect("read");
        std::fs::remove_dir(&delay).expect("removed");
        std::fs::write(&delay, "5000\n").expect("written");
        // A drive dropped inside a recording writes the delay back.
        hardware.record(Blanks::Every).expect("started");
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "0");
        drop(hardware);
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "5000");
    }
}
